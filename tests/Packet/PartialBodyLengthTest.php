<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Packet\{LiteralData, PacketList};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the length of the first partial body
 * (RFC 9580, section 4.2.1.4).
 */
class PartialBodyLengthTest extends OpenPGPTestCase
{
    public function testFirstPartialOf512OctetsIsRead(): void
    {
        $packets = PacketList::decode(self::literal(9, 512));
        $literal = $packets->getPackets()[0];
        $this->assertInstanceOf(LiteralData::class, $literal);
        $this->assertSame(512 + 256 - 6, strlen($literal->getData()));
    }

    public function testFirstPartialShorterThan512OctetsIsRejected(): void
    {
        foreach ([[8, 256], [0, 1]] as [$power, $length]) {
            try {
                PacketList::decode(self::literal($power, $length));
                $this->fail("A first partial of $length octets was read.");
            } catch (\UnexpectedValueException $e) {
                $this->assertStringContainsString("512", $e->getMessage());
            }
        }
    }

    /**
     * A literal data packet whose body is sent as a first partial of
     * 2^$power octets, followed by a last part of 256 octets.
     */
    private static function literal(int $power, int $length): string
    {
        $body = "b\x00\x00\x00\x00\x00" . str_repeat("x", $length + 256 - 6);
        return implode([
            "\xcb",
            chr(0xe0 | $power),
            substr($body, 0, $length),
            "\xc0\x40",
            substr($body, $length),
        ]);
    }
}
