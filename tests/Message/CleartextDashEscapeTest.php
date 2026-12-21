<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for dash-escaped text in the cleartext signature
 * framework. RFC 9580, section 7.2: any line may be dash-escaped, and the
 * reader strips the leading "- " before the text is hashed. An escaped
 * empty line ("- ") is an empty line of the text.
 */
class CleartextDashEscapeTest extends OpenPGPTestCase
{
    private static function key()
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
    }

    /**
     * Dash-escape every line of the signed text that is not escaped yet.
     */
    private static function escapeAllLines(string $armored): string
    {
        $lines = explode("\n", str_replace("\r\n", "\n", $armored));
        $start = array_search("", $lines, true);
        for ($i = $start + 1; $i < count($lines); $i++) {
            if (str_starts_with($lines[$i], "-----BEGIN PGP SIGNATURE-----")) {
                break;
            }
            if (!str_starts_with($lines[$i], "- ")) {
                $lines[$i] = "- " . $lines[$i];
            }
        }
        return implode("\n", $lines);
    }

    public function testAllLinesEscapedWithEmptyLine()
    {
        $key = self::key();
        $text = "Dear Bob,\n\nthe meeting is at noon.\n\nRegards";
        $armored = self::escapeAllLines(
            OpenPGP::signCleartext($text, [$key])->armor(),
        );
        $this->assertStringContainsString("\n- \n", $armored);
        $read = OpenPGP::readSignedMessage($armored);
        $this->assertSame(str_replace("\n", "\r\n", $text), $read->getText());
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testAllLinesEscapedWithoutEmptyLine()
    {
        $key = self::key();
        $armored = self::escapeAllLines(
            OpenPGP::signCleartext("Dear Bob,\nRegards", [$key])->armor(),
        );
        $read = OpenPGP::readSignedMessage($armored);
        $this->assertSame("Dear Bob,\r\nRegards", $read->getText());
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testEscapedDashLineKeepsOneDash()
    {
        $key = self::key();
        $text = "- item one\n-- two dashes";
        $read = OpenPGP::readSignedMessage(
            OpenPGP::signCleartext($text, [$key])->armor(),
        );
        $this->assertSame("- item one\r\n-- two dashes", $read->getText());
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }
}
