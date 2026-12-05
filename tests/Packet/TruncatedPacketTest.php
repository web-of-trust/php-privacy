<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\LiteralFormat;
use OpenPGP\Packet\{LiteralData, PacketList};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for packets cut short of the length in their header.
 */
class TruncatedPacketTest extends OpenPGPTestCase
{
    private static function literal(int $size): string
    {
        return (new LiteralData(
            str_repeat("A", $size),
            LiteralFormat::Binary,
        ))->encode();
    }

    public static function truncatedPackets(): array
    {
        $partial = self::literal(1000);
        return [
            "one-octet length" => [
                substr(self::literal(100), 0, -60),
            ],
            "partial body length, last part cut" => [
                substr(self::literal(1000), 0, -1),
            ],
            "two-octet length" => [
                "\xcb\xc1\x00" . str_repeat("\0", 200),
            ],
            "old format, two-octet length" => [
                "\xad\x01\x00" . str_repeat("\0", 200),
            ],
            "partial body length, first part cut" => [
                "\xcb\xe5" . str_repeat("\0", 31),
            ],
            "second packet cut" => [self::literal(10) . substr($partial, 0, 20)],
        ];
    }

    /**
     * @dataProvider truncatedPackets
     */
    public function testTruncatedPacketIsRejected(string $bytes): void
    {
        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage(
            "Packet is shorter than its length header says.",
        );
        PacketList::decode($bytes);
    }

    public function testCompletePacketsStillDecode(): void
    {
        $list = PacketList::decode(self::literal(100) . self::literal(1000));
        $this->assertCount(2, $list->getPackets());
        $this->assertSame(
            str_repeat("A", 1000),
            $list->getPackets()[1]->getData(),
        );
    }
}
