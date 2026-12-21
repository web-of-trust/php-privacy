<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Enum\{EcAlgorithm, KeyAlgorithm, KeyType};
use OpenPGP\Key\PrivateKey;
use OpenPGP\Packet\{PacketList, SecretKey, SecretSubkey};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a secret key whose primary key packet is public and
 * whose subkeys hold the secret key material. RFC 9580, section 10.2: a
 * transferable secret key may mix public and secret key packets. Such a key
 * signs with a signing subkey and decrypts with an encryption subkey; what
 * needs the secret primary key fails with an exception.
 */
class StrippedPrimaryKeyTest extends OpenPGPTestCase
{
    /** A key with an encryption subkey and a signing subkey. */
    private static function fullKey(): PrivateKey
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password")->addSubkey(
            "password",
            KeyAlgorithm::EdDsaLegacy,
            curve: EcAlgorithm::Ed25519,
            forSigning: true,
        )->decrypt("password");
    }

    /** The same key with the secret part of the primary key removed, as read from bytes (locked). */
    private static function strip(PrivateKey $key): PrivateKey
    {
        $packets = [];
        foreach ($key->getPacketList() as $packet) {
            $packets[] = $packet instanceof SecretKey && !$packet instanceof SecretSubkey
                ? $packet->getPublicKey()
                : $packet;
        }
        return PrivateKey::fromBytes((new PacketList($packets))->encode());
    }

    public function testStrippedKeyIsReadAndUnlocked()
    {
        $locked = self::strip(self::fullKey());
        $this->assertTrue($locked->isEncrypted());
        $this->assertFalse($locked->isDecrypted());
        $unlocked = $locked->decrypt("password");
        $this->assertTrue($unlocked->isDecrypted());
        $this->assertSame($locked->getKeyId(), $unlocked->getKeyId());
        $relocked = PrivateKey::fromBytes(
            $unlocked->encrypt("secret")->getPacketList()->encode(),
        );
        $this->assertFalse($relocked->isDecrypted());
        $this->assertTrue($relocked->decrypt("secret")->isDecrypted());
    }

    public function testStrippedKeySignsWithItsSubkey()
    {
        $full = self::fullKey();
        $stripped = self::strip($full)->decrypt("password");
        $signature = OpenPGP::signDetached(
            OpenPGP::createLiteralMessage("Hello World :)"),
            [$stripped],
        );
        $this->assertNotContains($full->getKeyId(), $signature->getSigningKeyIds());
        $verification = OpenPGP::verifyDetached(
            "Hello World :)",
            $signature->armor(),
            [$full->toPublic()],
        );
        $this->assertTrue($verification[0]->isVerified());
    }

    public function testStrippedKeyDecrypts()
    {
        $full = self::fullKey();
        $encrypted = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello World :)"),
            [$full->toPublic()],
        );
        $decrypted = OpenPGP::decrypt(
            $encrypted,
            [self::strip($full)->decrypt("password")],
        );
        $this->assertSame("Hello World :)", $decrypted->getLiteralData()->getData());
    }

    public function testStrippedKeyCannotCertify()
    {
        $stripped = self::strip(self::fullKey())->decrypt("password");
        $this->expectException(\RuntimeException::class);
        $stripped->addUsers(["Bob <bob@example.com>"]);
    }

    public function testStrippedKeyWithoutSigningSubkeyDoesNotSign()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Could not find valid signing key packet.");
        OpenPGP::signDetached(
            OpenPGP::createLiteralMessage("Hello World :)"),
            [self::strip($key)->decrypt("password")],
        );
    }

    public function testKeyWithoutSecretPacketIsNotASecretKey()
    {
        $public = self::fullKey()->toPublic();
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Key packet is not secret key type.");
        PrivateKey::fromBytes($public->getPacketList()->encode());
    }
}
