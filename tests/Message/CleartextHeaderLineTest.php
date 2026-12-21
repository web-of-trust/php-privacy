<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Armor;
use OpenPGP\Enum\{ArmorType, EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the cleartext signature framework (RFC 9580,
 * section 7.1): armor headers stand only between the armor header line and
 * the first empty line. A line of the signed text that has the form of a
 * header ("Key: value") is part of the text.
 */
class CleartextHeaderLineTest extends OpenPGPTestCase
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

    public function testTextLineOfHeaderFormIsSignedText()
    {
        $key = self::key();
        $text = "Dear Bob,\nAmount: 100 EUR\nRegards";
        $read = OpenPGP::readSignedMessage(
            OpenPGP::signCleartext($text, [$key])->armor()
        );
        $this->assertSame(
            "Dear Bob,\r\nAmount: 100 EUR\r\nRegards",
            $read->getText(),
        );
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testAddedLineOfHeaderFormBreaksTheSignature()
    {
        $key = self::key();
        $armored = OpenPGP::signCleartext("Dear Bob,\nRegards", [$key])->armor();
        $changed = str_replace(
            "Dear Bob,\n",
            "Dear Bob,\nPS: send it to Mallory\n",
            $armored,
        );
        $this->assertNotSame($armored, $changed);
        $read = OpenPGP::readSignedMessage($changed);
        $this->assertStringContainsString("PS: send it to Mallory", $read->getText());
        $this->assertFalse($read->verify([$key->toPublic()])[0]->isVerified());
        $this->assertTrue(
            OpenPGP::readSignedMessage($armored)->verify([$key->toPublic()])[0]
                ->isVerified()
        );
    }

    public function testHeadersBeforeTheEmptyLineAreStillHeaders()
    {
        $armor = Armor::decode(implode("\n", [
            "-----BEGIN PGP SIGNED MESSAGE-----",
            "Hash: SHA256",
            "",
            "Note: kept",
            "-----BEGIN PGP SIGNATURE-----",
            "Comment: signature header",
            "",
            "AAEC",
            "-----END PGP SIGNATURE-----",
        ]));
        $this->assertSame(ArmorType::SignedMessage, $armor->getType());
        $this->assertSame(
            ["Hash: SHA256", "Comment: signature header"],
            $armor->getHeaders(),
        );
        $this->assertSame("Note: kept", $armor->getText());
        $this->assertSame("\x00\x01\x02", $armor->getData());
    }
}
