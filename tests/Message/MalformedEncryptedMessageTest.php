<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\{Config, Helper};
use OpenPGP\Enum\{KeyType, LiteralFormat, SymmetricAlgorithm};
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{
    LiteralData,
    OnePassSignature,
    Signature,
    SymmetricKeyEncryptedSessionKey,
};
use OpenPGP\Packet\Key\SessionKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the grammar of the decrypted content of an encrypted
 * message (RFC 9580, section 10.3): one OpenPGP message, nothing else.
 */
class MalformedEncryptedMessageTest extends OpenPGPTestCase
{
    const PASSWORD = "password";
    const MESSAGE = "Hello World :)";
    const MESSAGE_0 = "First";
    const MESSAGE_1 = "Second";

    private static function packet(int $tag, string $body): string
    {
        $length = strlen($body);
        return chr(0xc0 | $tag) . ($length < 192
            ? chr($length)
            : chr((($length - 192) >> 8) + 192) . chr(($length - 192) & 0xff)
        ) . $body;
    }

    private static function literal(string $data): string
    {
        return self::packet(11, "b\0\0\0\0\0" . $data);
    }

    private static function compressed(string $packets): string
    {
        return self::packet(8, "\0" . $packets);
    }

    /**
     * A SEIPD v1 message to a password around the given plaintext bytes.
     */
    private static function encrypt(string $plaintext): string
    {
        $symmetric = SymmetricAlgorithm::Aes256;
        $sessionKey = SessionKey::produceKey($symmetric);
        $toHash = implode([
            Helper::generatePrefix($symmetric),
            $plaintext,
            "\xd3\x14",
        ]);
        $cipher = $symmetric->cipherEngine(Config::CIPHER_MODE);
        $cipher->disablePadding();
        $cipher->setKey($sessionKey->getEncryptionKey());
        $cipher->setIV(str_repeat("\0", $symmetric->blockSize()));
        return SymmetricKeyEncryptedSessionKey::encryptSessionKey(
            self::PASSWORD,
            $sessionKey,
        )->encode() . self::packet(
            18,
            "\x01" . $cipher->encrypt($toHash . sha1($toHash, true)),
        );
    }

    private static function decrypt(string $plaintext): string
    {
        return EncryptedMessage::fromBytes(self::encrypt($plaintext))
            ->decrypt([], [self::PASSWORD])
            ->getLiteralData()
            ->getData();
    }

    public function testMalformedContentIsRejected()
    {
        $key = OpenPGP::generateKey(
            ["test <test@example.org>"],
            self::PASSWORD,
            KeyType::Ecc,
        )->decrypt(self::PASSWORD);
        $signature = Signature::createLiteralData(
            $key->getSigningKeyPacket(),
            new LiteralData(self::MESSAGE, LiteralFormat::Binary),
        );
        $onePass = OnePassSignature::fromSignature($signature, 1)->encode();
        $publicKey = $key->getKeyPacket()->getPublicKey()->encode();
        $literal = self::literal(self::MESSAGE);
        $first = self::literal(self::MESSAGE_0);
        $second = self::literal(self::MESSAGE_1);
        $mdc = self::packet(19, str_repeat("\0", 20));
        $pkesk = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::MESSAGE),
            [$key->toPublic()],
        )->getPacketList()->getPackets()[0]->encode();

        $malformed = [
            "two literal packets" => $first . $second,
            "first literal compressed" => self::compressed($first) . $second,
            "second literal compressed" => $first . self::compressed($second),
            "one-pass signature without signature" => $onePass . $literal,
            "signature after the literal" => $literal . $signature->encode(),
            "encrypted session key before the literal" => $pkesk . $literal,
            "encrypted session key after the literal" => $literal . $pkesk,
            "key before the literal" => $publicKey . $literal,
            "key after the literal" => $literal . $publicKey,
            "MDC packet before the literal" => $mdc . $literal,
            "MDC packet after the literal" => $literal . $mdc,
            "short MDC packet holding a literal" => "\xd3" . chr(20 - strlen($first)) .
                str_repeat("\0", 20 - strlen($first)) . $first . $second,
            "long MDC packet holding a literal" => "\xd3" . chr(20 + strlen($first)) .
                str_repeat("\0", 20) . $first . $second,
        ];
        $accepted = [];
        foreach ($malformed as $name => $plaintext) {
            try {
                $accepted[$name] = self::decrypt($plaintext);
            } catch (\RuntimeException) {
            }
        }
        $this->assertSame([], $accepted);

        // Well-formed content is still read.
        $wellFormed = [
            "literal" => $literal,
            "compressed literal" => self::compressed($literal),
            "signature and literal" => $signature->encode() . $literal,
            "one-pass signed literal" => $onePass . $literal . $signature->encode(),
            "marker before and after" => self::packet(10, "PGP") . $literal .
                self::packet(10, "PGP"),
            "unknown non-critical packet" => self::packet(59, "\0\1\2") . $literal,
        ];
        foreach ($wellFormed as $name => $plaintext) {
            $this->assertSame(self::MESSAGE, self::decrypt($plaintext), $name);
        }
    }
}
