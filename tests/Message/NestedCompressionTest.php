<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Enum\CompressionAlgorithm;
use OpenPGP\Message\LiteralMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{CompressedData, PacketList};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for literal data inside nested compressed data packets.
 */
class NestedCompressionTest extends OpenPGPTestCase
{
    public function testLiteralDataInThreeCompressionLayersIsRead(): void
    {
        $message = new LiteralMessage(
            PacketList::decode(self::nested(3)->encode()),
        );
        $this->assertSame("Hello", $message->getLiteralData()->getData());
    }

    public function testNestingBeyondTheLimitIsRejected(): void
    {
        $bytes = self::nested(Config::getMaxCompressionNesting() + 1)->encode();
        $this->expectException(\RuntimeException::class);
        PacketList::decode($bytes);
    }

    private static function nested(int $layers): PacketList
    {
        $packetList = OpenPGP::createLiteralMessage("Hello")->getPacketList();
        for ($i = 0; $i < $layers; $i++) {
            $packetList = new PacketList([
                CompressedData::fromPacketList(
                    $packetList,
                    CompressionAlgorithm::Zip,
                ),
            ]);
        }
        return $packetList;
    }
}
