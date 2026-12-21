<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for armor headers of a cleartext signed message. RFC 9580,
 * section 7.1: between the cleartext header line and the first empty line
 * the only armor header permitted is Hash; a verifier must decline to
 * validate a message with any other armor header in that location. Headers
 * of the signature block are not affected.
 */
class CleartextOnlyHashHeaderTest extends OpenPGPTestCase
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

    private static function insertAfter(
        string $armored,
        string $begin,
        string $header,
    ): string {
        $lines = explode("\n", str_replace("\r\n", "\n", $armored));
        $index = array_search($begin, $lines, true);
        array_splice($lines, $index + 1, 0, [$header]);
        return implode("\n", $lines);
    }

    public function testOtherHeaderInCleartextBlockIsRejected()
    {
        $armored = self::insertAfter(
            OpenPGP::signCleartext("Hello World :)", [self::key()])->armor(),
            "-----BEGIN PGP SIGNED MESSAGE-----",
            "Comment: not part of the signed text",
        );
        $this->expectException(\UnexpectedValueException::class);
        OpenPGP::readSignedMessage($armored);
    }

    public function testHashHeaderInCleartextBlockIsRead()
    {
        $key = self::key();
        $armored = OpenPGP::signCleartext("Hello World :)", [$key])->armor();
        $this->assertStringContainsString("\nHash: ", $armored);
        $read = OpenPGP::readSignedMessage($armored);
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testHeaderInSignatureBlockIsRead()
    {
        $key = self::key();
        $armored = self::insertAfter(
            OpenPGP::signCleartext("Hello World :)", [$key])->armor(),
            "-----BEGIN PGP SIGNATURE-----",
            "Comment: allowed here",
        );
        $read = OpenPGP::readSignedMessage($armored);
        $this->assertSame("Hello World :)", $read->getText());
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }
}
