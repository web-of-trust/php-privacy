<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Packet\PacketList;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for packets whose content is malformed.
 */
class MalformedPacketTest extends OpenPGPTestCase
{
    public static function malformedPackets(): array
    {
        return [
            "signature body of three octets" => ["\xc2\x03\x04\x00\x16"],
            "signature with hash algorithm 99" => [
                "\xc2\x06\x04\x00\x16\x63\x00\x00",
            ],
            "public key packet with only a version" => ["\xc6\x01\x04"],
            "one-pass signature of type 0x77" => [
                "\xc4\x0d\x03\x77\x08\x16" . str_repeat("\0", 9),
            ],
            "literal data in format 0x7a" => [
                "\xcb\x06\x7a\x00\x00\x00\x00\x00",
            ],
        ];
    }

    /**
     * @dataProvider malformedPackets
     */
    public function testMalformedPacketRaisesLibraryException(
        string $bytes,
    ): void {
        try {
            // A short read still raises a PHP warning before it fails.
            @PacketList::decode($bytes);
            $this->fail("Malformed packet was accepted.");
        } catch (\Exception $e) {
            $this->assertInstanceOf(\UnexpectedValueException::class, $e);
            $this->assertSame("Malformed packet data.", $e->getMessage());
            $this->assertInstanceOf(\Error::class, $e->getPrevious());
        }
    }

    public function testWellFormedPacketStillDecodes(): void
    {
        $list = PacketList::decode("\xcb\x06\x62\x00\x00\x00\x00\x00");
        $this->assertCount(1, $list->getPackets());
    }
}
