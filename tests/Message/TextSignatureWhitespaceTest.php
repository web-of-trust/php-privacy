<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{EcAlgorithm, KeyType, SignatureType};
use OpenPGP\Message\Signature;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList, Signature as SignaturePacket};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for text signatures (RFC 9580, section 5.2.1): the data
 * is signed with line endings converted to CR LF, and trailing whitespace
 * is part of it. Only the cleartext signature framework (section 7)
 * ignores trailing whitespace.
 */
class TextSignatureWhitespaceTest extends OpenPGPTestCase
{
    public function testTrailingWhitespaceIsSigned()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $public = $key->toPublic();
        $sign = static fn(string $data) => new Signature(new PacketList([
            SignaturePacket::createLiteralData(
                $key->getSecretKeyPacket(),
                LiteralData::fromText($data),
            ),
        ]));
        $text = "one\ntwo\nthree\n";
        $signature = $sign($text);
        $this->assertSame(
            SignatureType::Text,
            $signature->getPackets()[0]->getSignatureType(),
        );
        $verified = static fn(string $data) => $signature->verify(
            [$public],
            LiteralData::fromText($data),
        )[0]->isVerified();

        $this->assertTrue($verified($text));
        $this->assertTrue($verified("one\r\ntwo\r\nthree\r\n"));
        $this->assertFalse($verified("one \ntwo\nthree\n"));
        $this->assertFalse($verified("one\ntwo\t\nthree\n"));
        $this->assertFalse($verified("one\ntwo\nthree \n"));

        // A text signature over data with trailing whitespace covers it.
        $withSpace = "one \ntwo\n";
        $signature = $sign($withSpace);
        $this->assertTrue(
            $signature->verify([$public], LiteralData::fromText($withSpace))[0]
                ->isVerified()
        );
        $this->assertFalse(
            $signature->verify([$public], LiteralData::fromText("one\ntwo\n"))[0]
                ->isVerified()
        );
    }

    public function testCleartextSignatureStillIgnoresTrailingWhitespace()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $signed = OpenPGP::signCleartext("one \ntwo\n", [$key]);
        $read = OpenPGP::readSignedMessage($signed->armor());
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testInvalidUtf8IsSignedAsGiven()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $public = $key->toPublic();
        $signature = new Signature(new PacketList([
            SignaturePacket::createLiteralData(
                $key->getSecretKeyPacket(),
                LiteralData::fromText("amount: ?00 EUR"),
            ),
        ]));
        $verified = static fn(string $data) => $signature->verify(
            [$public],
            LiteralData::fromText($data),
        )[0]->isVerified();

        $this->assertTrue($verified("amount: ?00 EUR"));
        // The octet 0xFF is not valid UTF-8; it must not be read as "?".
        $this->assertFalse($verified("amount: \xff00 EUR"));
    }
}
