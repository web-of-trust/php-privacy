<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Common\Armor;
use OpenPGP\Enum\KeyType;
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the CRC-24 checksum line by default (RFC 9580,
 * section 6.1). Some readers, for example GnuPG 2.4.4, do not read armored
 * data without the line when the encoded data ends without padding, that
 * is when its length is a multiple of three. The line is written by
 * default for such readers; reading never depends on it.
 */
class ArmorChecksumDefaultTest extends OpenPGPTestCase
{
    private const CHECKSUM_LINE = '/^=[A-Za-z0-9+\/]{4}$/m';

    public function testChecksumLineIsWrittenByDefault()
    {
        // A literal message whose length is a multiple of three, so that
        // the encoded data ends without "=".
        $message = null;
        for ($i = 0; $i < 3 && $message === null; $i++) {
            $candidate = OpenPGP::createLiteralMessage(str_repeat("a", 30 + $i));
            if (strlen($candidate->getPacketList()->encode()) % 3 === 0) {
                $message = $candidate;
            }
        }
        $this->assertNotNull($message);
        $armored = $message->armor();
        $this->assertMatchesRegularExpression(self::CHECKSUM_LINE, $armored);
        $this->assertSame(
            $message->getPacketList()->encode(),
            Armor::decode($armored)->getData(),
        );

        // Armored data without the line is still read.
        $without = preg_replace(self::CHECKSUM_LINE . "\n", "", $armored);
        $this->assertDoesNotMatchRegularExpression(self::CHECKSUM_LINE, $without);
        $this->assertSame(
            $message->getPacketList()->encode(),
            Armor::decode($without)->getData(),
        );
    }

    public function testNoChecksumLineForVersion6Keys()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Curve25519,
        );
        $this->assertDoesNotMatchRegularExpression(
            self::CHECKSUM_LINE,
            $key->toPublic()->armor(),
        );
    }
}
