<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{EcAlgorithm, HashAlgorithm, KeyType, SignatureType};
use OpenPGP\Key\PublicKey;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, Signature, SignatureSubpacket};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for parts of a certificate or a message that the parser
 * does not know: a subkey, a signature, a one-pass signature or an
 * encrypted session key of an unknown version, algorithm or parameter is
 * ignored, and the rest stays readable.
 */
class UnknownPartsTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Config::presetRFC4880();
    }

    private static function packet(int $tag, string $body): string
    {
        return chr(0xc0 | $tag) . chr(strlen($body)) . $body;
    }

    public function testUnknownPartsOfACertificateAreIgnored()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $certificate = $key->toPublic()->getPacketList()->encode();
        $time = pack("N", time());
        // An ECDH subkey on a curve with an unknown OID.
        $oid = "\x2b\x06\x01\x04\x01\x82\xa2\x5a\x63";
        $unknownCurve = self::packet(
            14,
            "\x04" . $time . "\x12" . chr(strlen($oid)) . $oid .
                "\x00\x08\xff\x03\x01\x08\x07",
        );
        // A subkey of version 23.
        $version23 = self::packet(14, "\x17" . $time . "\x16\x00\x00");
        // A certification by a key of the unknown algorithm 99.
        $userID = $key->getUsers()[0]->getUserIDPacket();
        $unknownAlgorithm = self::packet(
            2,
            "\x04\x10\x63\x08\x00\x00\x00\x00\x00\x00",
        );
        // A certification with an unknown critical subpacket.
        $critical = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::CertGeneric,
            $key->getKeyPacket()->getPublicKey()->getSignBytes() .
                $userID->getSignBytes(),
            HashAlgorithm::Sha256,
            [new SignatureSubpacket(99, "x", true)],
        )->encode();

        foreach (
            [
                "subkey on an unknown curve" => $certificate . $unknownCurve,
                "subkey of version 23" => $certificate . $version23,
                "certification by an unknown algorithm" =>
                    $certificate . $unknownAlgorithm,
                "certification with an unknown critical subpacket" =>
                    $certificate . $critical,
            ]
            as $name => $bytes
        ) {
            $read = PublicKey::fromBytes($bytes);
            $this->assertSame(
                $key->getFingerprint(),
                $read->getFingerprint(),
                $name,
            );
            $this->assertCount(1, $read->getSubkeys(), $name);
        }
    }

    public function testUnknownPartsOfAMessageAreIgnored()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            [$key->toPublic()],
        );
        [$pkesk, $seipd] = array_map(
            static fn($packet) => $packet->encode(),
            $message->getPacketList()->getPackets(),
        );
        $unknown = [
            "PKESK of the unknown algorithm 99" => self::packet(
                1,
                "\x03" . str_repeat("\x01", 8) . "\x63\x00\x08\xff",
            ),
            "PKESK of version 23" => self::packet(1, "\x17\x01\x02\x03"),
            "SKESK of version 23" => self::packet(3, "\x17\x09\x03\x08"),
            "SKESK with the unknown S2K type 23" => self::packet(
                3,
                "\x04\x09\x17\x08",
            ),
        ];
        foreach ($unknown as $name => $esk) {
            foreach ([$esk . $pkesk, $pkesk . $esk] as $esks) {
                $this->assertSame(
                    "Hello",
                    OpenPGP::readEncryptedMessage(
                        \OpenPGP\Common\Armor::encode(
                            \OpenPGP\Enum\ArmorType::Message,
                            $esks . $seipd,
                        )
                    )
                        ->decrypt([$key])
                        ->getLiteralData()
                        ->getData(),
                    $name,
                );
            }
        }

        // A signature and a one-pass signature of version 23 next to the
        // literal data are ignored.
        $list = PacketList::decode(
            self::packet(4, "\x17\x00\x08\x16") .
                self::packet(11, "b\0\0\0\0\0Hello") .
                self::packet(2, "\x17\x00\x16\x08")
        );
        $this->assertCount(1, $list->getPackets());
    }
}
