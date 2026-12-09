<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{KeyType, LiteralFormat};
use OpenPGP\Message\LiteralMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, OnePassSignature, Signature};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the grammar of a signed message (RFC 9580,
 * section 10.3): one OpenPGP message, nothing else.
 */
class MalformedSignedMessageTest extends OpenPGPTestCase
{
    const MESSAGE = "Hello World :)";
    const MESSAGE_0 = "First";
    const MESSAGE_1 = "Second";

    private static function packet(int $tag, string $body): string
    {
        return chr(0xc0 | $tag) . chr(strlen($body)) . $body;
    }

    private static function literal(string $data): string
    {
        return self::packet(11, "b\0\0\0\0\0" . $data);
    }

    public function testMalformedSignedMessagesAreNotVerified()
    {
        $key = OpenPGP::generateKey(
            ["test <test@example.org>"],
            "password",
            KeyType::Ecc,
        )->decrypt("password");
        $sign = static fn(string $data) => Signature::createLiteralData(
            $key->getSigningKeyPacket(),
            new LiteralData($data, LiteralFormat::Binary),
        );
        $signature = $sign(self::MESSAGE);
        $onePass = OnePassSignature::fromSignature($signature, 1)->encode();
        $signed = static fn(string $packets) => $onePass . $packets .
            $signature->encode();
        $signature0 = $sign(self::MESSAGE_0);
        $signature1 = $sign(self::MESSAGE_1);
        $literal = self::literal(self::MESSAGE);
        $publicKey = $key->getKeyPacket()->getPublicKey()->encode();
        $mdc = self::packet(19, str_repeat("\0", 20));

        $malformed = [
            "two messages, concatenated" =>
                OnePassSignature::fromSignature($signature0, 1)->encode() .
                self::literal(self::MESSAGE_0) . $signature0->encode() .
                OnePassSignature::fromSignature($signature1, 1)->encode() .
                self::literal(self::MESSAGE_1) . $signature1->encode(),
            "two literal packets" =>
                OnePassSignature::fromSignature($signature0, 0)->encode() .
                OnePassSignature::fromSignature($signature1, 1)->encode() .
                self::literal(self::MESSAGE_0) . self::literal(self::MESSAGE_1) .
                $signature1->encode() . $signature0->encode(),
            "signature after the literal" => $literal . $signature->encode(),
            "key before the literal" => $signed($publicKey . $literal),
            "key after the literal" => $signed($literal . $publicKey),
            "MDC packet before the literal" => $signed($mdc . $literal),
            "MDC packet after the literal" => $signed($literal . $mdc),
        ];
        $verified = [];
        foreach ($malformed as $name => $bytes) {
            try {
                foreach (
                    LiteralMessage::fromBytes($bytes)->verify([$key->toPublic()])
                    as $verification
                ) {
                    if ($verification->isVerified()) {
                        $verified[] = $name;
                    }
                }
            } catch (\RuntimeException) {
            }
        }
        $this->assertSame([], $verified);

        // Well-formed signed messages are still verified.
        $wellFormed = [
            "one-pass signed literal" => $signed($literal),
            "signature and literal" => $signature->encode() . $literal,
            "marker before and after" => $signed(
                self::packet(10, "PGP") . $literal . self::packet(10, "PGP")
            ),
            "unknown non-critical packet" => $signed(
                self::packet(59, "\0\1\2") . $literal
            ),
        ];
        foreach ($wellFormed as $name => $bytes) {
            $verifications = LiteralMessage::fromBytes($bytes)->verify([
                $key->toPublic(),
            ]);
            $this->assertTrue($verifications[0]->isVerified(), $name);
        }
    }
}
