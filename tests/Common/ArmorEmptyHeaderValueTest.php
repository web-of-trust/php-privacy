<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Common\Armor;
use OpenPGP\Enum\{ArmorType, EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for an armor header with an empty value. RFC 9580,
 * section 6.2.2: a header is a key, a colon, a single space and a value;
 * improperly formatted headers should be recovered from. "Version: " is a
 * header with an empty value, not the first line of the armored data.
 */
class ArmorEmptyHeaderValueTest extends OpenPGPTestCase
{
    /**
     * Insert a header after the last armor header line, that is in the
     * signature block of a cleartext signed message (RFC 9580, section 7.1
     * permits only Hash in the cleartext block).
     */
    private static function insertHeader(string $armored, string $header): string
    {
        $lines = explode("\n", str_replace("\r\n", "\n", $armored));
        $last = 0;
        foreach ($lines as $index => $line) {
            if (str_starts_with($line, "-----BEGIN ")) {
                $last = $index;
            }
        }
        array_splice($lines, $last + 1, 0, [$header]);
        return implode("\n", $lines);
    }

    public function testArmoredDataWithEmptyHeaderValue()
    {
        $data = random_bytes(64);
        $armored = self::insertHeader(
            Armor::encode(ArmorType::Message, $data),
            "Version: ",
        );
        $armor = Armor::decode($armored);
        $this->assertSame($data, $armor->getData());
        $this->assertContains("Version:", $armor->getHeaders());
    }

    public function testEmptyHeaderValueWithCarriageReturn()
    {
        $data = random_bytes(64);
        $armored = str_replace(
            "\n",
            "\r\n",
            self::insertHeader(Armor::encode(ArmorType::Message, $data), "Version: "),
        );
        $this->assertSame($data, Armor::decode($armored)->getData());
    }

    public function testCleartextMessageWithEmptyHeaderValue()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $armored = self::insertHeader(
            OpenPGP::signCleartext("Hello World :)", [$key])->armor(),
            "Version: ",
        );
        $read = OpenPGP::readSignedMessage($armored);
        $this->assertSame("Hello World :)", $read->getText());
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testHeaderWithoutSpaceIsNotAHeader()
    {
        $armored = self::insertHeader(
            Armor::encode(ArmorType::Message, random_bytes(64)),
            "Version:",
        );
        try {
            $headers = Armor::decode($armored)->getHeaders();
        } catch (\Throwable) {
            // Read as armored data, the line breaks the base64 encoding.
            $headers = [];
        }
        $this->assertNotContains("Version:", $headers);
    }
}
