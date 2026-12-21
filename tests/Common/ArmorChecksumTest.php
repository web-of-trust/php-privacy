<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Common\{Armor, Config};
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\{ArmorType, EcAlgorithm, KeyType};
use OpenPGP\Key\PublicKey;
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the CRC-24 checksum line of ASCII armor
 * (RFC 9580, section 6.1).
 */
class ArmorChecksumTest extends OpenPGPTestCase
{
    private const CHECKSUM_LINE = '/^=[A-Za-z0-9+\/]{4}$/m';

    protected function setUp(): void
    {
        parent::setUp();
        Config::presetRFC4880();
        Config::setAeadProtect(false);
        Config::setChecksumRequired(false);
    }

    protected function tearDown(): void
    {
        Config::presetRFC4880();
        Config::setAeadProtect(false);
        Config::setChecksumRequired(true);
        parent::tearDown();
    }

    private static function v4Key(): PrivateKeyInterface
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        );
    }

    private static function v6Key(): PrivateKeyInterface
    {
        Config::presetRFC9580();
        $key = OpenPGP::generateKey(
            ["Bob <bob@example.com>"],
            "password",
            KeyType::Curve25519,
        );
        Config::presetRFC4880();
        return $key;
    }

    private static function armored(bool $withChecksum): string
    {
        Config::setChecksumRequired($withChecksum);
        $armored = Armor::encode(ArmorType::Message, random_bytes(100));
        Config::setChecksumRequired(false);
        return $armored;
    }

    public function testReadingAcceptsMatchingChecksum()
    {
        $armored = self::armored(true);
        $this->assertMatchesRegularExpression(self::CHECKSUM_LINE, $armored);
        foreach ([false, true] as $required) {
            Config::setChecksumRequired($required);
            $this->assertSame(100, strlen(Armor::decode($armored)->getData()));
        }
    }

    public function testReadingAcceptsMissingChecksum()
    {
        $armored = self::armored(false);
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $armored);
        foreach ([false, true] as $required) {
            Config::setChecksumRequired($required);
            $this->assertSame(100, strlen(Armor::decode($armored)->getData()));
        }
    }

    public function testReadingAcceptsWrongChecksum()
    {
        $armored = self::armored(true);
        $data = Armor::decode($armored)->getData();
        $wrong = preg_replace_callback(
            self::CHECKSUM_LINE,
            static fn($m) => $m[0] === "=AAAA" ? "=AAAB" : "=AAAA",
            $armored,
        );
        $this->assertNotSame($armored, $wrong);
        foreach ([false, true] as $required) {
            Config::setChecksumRequired($required);
            $this->assertSame($data, Armor::decode($wrong)->getData());
        }
    }

    public function testReadingAcceptsMalformedChecksum()
    {
        $armored = self::armored(true);
        $data = Armor::decode($armored)->getData();
        $malformed = preg_replace(self::CHECKSUM_LINE, "=A*", $armored);
        $this->assertNotSame($armored, $malformed);
        foreach ([false, true] as $required) {
            Config::setChecksumRequired($required);
            $this->assertSame($data, Armor::decode($malformed)->getData());
        }
    }

    public function testNoChecksumLineWithoutTheSetting()
    {
        $v4 = self::v4Key();
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $v4->toPublic()->armor());
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $v4->armor());
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello\n"),
            passwords: ["password"],
        );
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $message->armor());
    }

    public function testChecksumLineForVersion4Key()
    {
        $v4 = self::v4Key();
        $this->assertSame(4, $v4->getVersion());
        Config::setChecksumRequired(true);
        $this->assertMatchesRegularExpression(self::CHECKSUM_LINE, $v4->toPublic()->armor());
        $this->assertMatchesRegularExpression(self::CHECKSUM_LINE, $v4->armor());
    }

    public function testNoChecksumLineForVersion6PublicKey()
    {
        $v6 = self::v6Key();
        $this->assertSame(6, $v6->getVersion());
        Config::setChecksumRequired(true);
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $v6->toPublic()->armor());
        $this->assertDoesNotMatchRegularExpression(
            self::CHECKSUM_LINE,
            PublicKey::armorPublicKeys([$v6, self::v6Key()]),
        );
        // A keyring with a version 4 key still gets the line.
        $this->assertMatchesRegularExpression(
            self::CHECKSUM_LINE,
            PublicKey::armorPublicKeys([$v6, self::v4Key()]),
        );
    }

    public function testNoChecksumLineForVersion6SecretKey()
    {
        $v6 = self::v6Key();
        Config::setChecksumRequired(true);
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $v6->armor());
    }

    public function testNoChecksumLineForVersion6Signatures()
    {
        $v6 = self::v6Key();
        $v4 = self::v4Key();
        Config::setChecksumRequired(true);
        // A detached signature and a cleartext signed message
        // with version 6 signatures only.
        $this->assertDoesNotMatchRegularExpression(
            self::CHECKSUM_LINE,
            OpenPGP::signDetachedCleartext("Hello\n", [$v6])->armor(),
        );
        $this->assertDoesNotMatchRegularExpression(
            self::CHECKSUM_LINE,
            OpenPGP::signCleartext("Hello\n", [$v6])->armor(),
        );
        // A version 4 signature, alone or next to a version 6 one,
        // still gets the line.
        $this->assertMatchesRegularExpression(
            self::CHECKSUM_LINE,
            OpenPGP::signDetachedCleartext("Hello\n", [$v4])->armor(),
        );
        $this->assertMatchesRegularExpression(
            self::CHECKSUM_LINE,
            OpenPGP::signDetachedCleartext("Hello\n", [$v6, $v4])->armor(),
        );
        $this->assertMatchesRegularExpression(
            self::CHECKSUM_LINE,
            OpenPGP::signCleartext("Hello\n", [$v4])->armor(),
        );
    }

    public function testNoChecksumLineForMessageEndingWithV2Seipd()
    {
        // Encrypted to a key, so that no Argon2 string-to-key is needed.
        $v6 = self::v6Key();
        Config::presetRFC9580();
        Config::setAeadProtect(true);
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello\n"),
            [$v6->toPublic()],
        );
        Config::setChecksumRequired(true);
        $armored = $message->armor();
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $armored);
        $this->assertSame(
            "Hello\n",
            OpenPGP::decrypt(
                OpenPGP::readEncryptedMessage($armored),
                [$v6],
            )->getLiteralData()->getData(),
        );
    }

    public function testChecksumLineForMessageWithV1Seipd()
    {
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello\n"),
            passwords: ["password"],
        );
        Config::setChecksumRequired(true);
        $this->assertMatchesRegularExpression(self::CHECKSUM_LINE, $message->armor());
    }
}
