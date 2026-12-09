<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{KeyType, SignatureSubpacketType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the issuer key ID subpacket in version 6 signatures
 * (RFC 9580, section 5.2.3.12).
 */
class V6IssuerKeyIdTest extends OpenPGPTestCase
{
    protected function tearDown(): void
    {
        Config::presetRFC4880();
        parent::tearDown();
    }

    public function testV6SignatureHasNoIssuerKeyId(): void
    {
        Config::presetRFC9580();
        $key = OpenPGP::generateKey(
            ["v6 user <v6@example.org>"],
            "password",
            KeyType::Curve25519,
        );
        $key = OpenPGP::decryptPrivateKey($key->armor(), "password");
        $this->assertSame(6, $key->getVersion());

        $signature = OpenPGP::signDetached(
            OpenPGP::createLiteralMessage("Hello"),
            [$key],
        );
        $packet = $signature->getPackets()[0];
        $this->assertSame(6, $packet->getVersion());
        $this->assertSame(
            0,
            self::countIssuerKeyId([
                ...$packet->getHashedSubpackets(),
                ...$packet->getUnhashedSubpackets(),
            ]),
        );
        $this->assertSame($key->getKeyID(), $packet->getIssuerKeyID());
        $this->assertTrue(
            $signature->verify(
                [$key->toPublic()],
                OpenPGP::createLiteralMessage("Hello")->getLiteralData(),
            )[0]->isVerified(),
        );

        // the self-signatures of a new version 6 key carry none either
        foreach ($key->getPacketList() as $packet) {
            if ($packet instanceof \OpenPGP\Type\SignaturePacketInterface) {
                $this->assertSame(
                    0,
                    self::countIssuerKeyId($packet->getHashedSubpackets()),
                );
            }
        }
    }

    public function testV4SignatureKeepsIssuerKeyId(): void
    {
        $key = OpenPGP::generateKey(
            ["v4 user <v4@example.org>"],
            "password",
            KeyType::Ecc,
        );
        $key = OpenPGP::decryptPrivateKey($key->armor(), "password");
        $packet = OpenPGP::signDetached(
            OpenPGP::createLiteralMessage("Hello"),
            [$key],
        )->getPackets()[0];
        $this->assertSame(4, $packet->getVersion());
        $this->assertSame(
            1,
            self::countIssuerKeyId($packet->getHashedSubpackets()),
        );
    }

    private static function countIssuerKeyId(array $subpackets): int
    {
        return count(
            array_filter(
                $subpackets,
                static fn($subpacket) => $subpacket->getType() ===
                    SignatureSubpacketType::IssuerKeyID->value,
            ),
        );
    }
}
