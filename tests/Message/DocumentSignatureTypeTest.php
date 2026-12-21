<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\{KeyInterface, PrivateKeyInterface};
use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Enum\{EcAlgorithm, HashAlgorithm, KeyType, LiteralFormat, SignatureType};
use OpenPGP\Message\Signature as MessageSignature;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList, Signature};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the signature type of a signature over data
 * (RFC 9580, section 5.2.1).
 */
class DocumentSignatureTypeTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Config::presetRFC4880();
    }

    private static function key(): PrivateKeyInterface
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
    }

    private static function verifies(
        SignaturePacketInterface $signature,
        LiteralData $literal,
        KeyInterface $key,
    ): bool {
        $verifications = (new MessageSignature(
            new PacketList([$signature]),
        ))->verify([$key], $literal);
        return count($verifications) === 1 && $verifications[0]->isVerified();
    }

    private static function sign(
        PrivateKeyInterface $key,
        SignatureType $type,
        string $data,
    ): Signature {
        return Signature::createSignature(
            $key->getSecretKeyPacket(),
            $type,
            $data,
            HashAlgorithm::Sha256,
        );
    }

    public function testCertificationIsNotASignatureOverData(): void
    {
        $key = self::key();
        $public = OpenPGP::readPublicKey($key->toPublic()->armor());
        $certification = $public->getUsers()[0]->getSelfCertifications()[0];
        $certifiedData =
            $public->getKeyPacket()->getSignBytes() .
            $public->getUsers()[0]->getUserIDPacket()->getSignBytes();

        $this->assertFalse(
            self::verifies(
                $certification,
                new LiteralData($certifiedData, LiteralFormat::Binary),
                $public,
            ),
        );
    }

    public function testBinarySignatureCoversTheExactOctets(): void
    {
        $key = self::key();
        $signed = "pay 100\r\nto Bob\r\n";
        $signature = self::sign($key, SignatureType::Binary, $signed);

        $this->assertTrue(
            self::verifies(
                $signature,
                new LiteralData($signed, LiteralFormat::Binary),
                $key->toPublic(),
            ),
        );
        // Other octets that only become equal after text normalisation.
        $this->assertFalse(
            self::verifies(
                $signature,
                new LiteralData("pay 100  \nto Bob \n", LiteralFormat::Utf8),
                $key->toPublic(),
            ),
        );
    }

    public function testBinarySignatureOverTextLiteralVerifies(): void
    {
        $key = self::key();
        $text = "line one \nline two\n";
        $signature = self::sign($key, SignatureType::Binary, $text);

        $this->assertTrue(
            self::verifies(
                $signature,
                new LiteralData($text, LiteralFormat::Utf8),
                $key->toPublic(),
            ),
        );
    }

    public function testTextSignatureStillVerifies(): void
    {
        $key = self::key();
        $read = OpenPGP::readSignedMessage(
            OpenPGP::signCleartext("line one\nline two", [$key])->armor(),
        );

        $this->assertSame(
            SignatureType::Text,
            $read->getSignature()->getPackets()[0]->getSignatureType(),
        );
        $this->assertTrue(
            $read->verify([$key->toPublic()])[0]->isVerified(),
        );
    }
}
