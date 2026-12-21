<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the "Hash" armor header of the cleartext signature
 * framework. RFC 9580, section 6.2.2.3: the header is deprecated and should
 * only be emitted if the message has a v4 signature using a SHA-2 algorithm.
 */
class CleartextHashHeaderTest extends OpenPGPTestCase
{
    private static function v4Key()
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
    }

    private static function v6Key()
    {
        return OpenPGP::generateKey(
            ["Bob <bob@example.com>"],
            "password",
            KeyType::Curve25519,
        )->decrypt("password");
    }

    private static function hashHeaders(string $armored): array
    {
        $head = explode("\n\n", str_replace("\r\n", "\n", $armored), 2)[0];
        preg_match_all('/^Hash: (.+)$/m', $head, $matches);
        return $matches[1];
    }

    private static function v4HashNames($signed): array
    {
        $names = [];
        foreach ($signed->getSignature()->getPackets() as $packet) {
            if ($packet->getVersion() === 4) {
                $names[] = strtoupper(
                    str_replace("_", "-", $packet->getHashAlgorithm()->name),
                );
            }
        }
        return $names;
    }

    public function testV6SignatureHasNoHashHeader()
    {
        $key = self::v6Key();
        $this->assertSame(6, $key->getVersion());
        $armored = OpenPGP::signCleartext("Hello", [$key])->armor();
        $this->assertSame([], self::hashHeaders($armored));
        $this->assertStringStartsWith(
            "-----BEGIN PGP SIGNED MESSAGE-----\n\nHello",
            str_replace("\r\n", "\n", $armored),
        );
        $read = OpenPGP::readSignedMessage($armored);
        $this->assertTrue($read->verify([$key->toPublic()])[0]->isVerified());
    }

    public function testV4Sha2SignatureKeepsHashHeader()
    {
        $key = self::v4Key();
        $this->assertSame(4, $key->getVersion());
        $signed = OpenPGP::signCleartext("Hello", [$key]);
        $this->assertSame(
            self::v4HashNames($signed),
            self::hashHeaders($signed->armor()),
        );
        $this->assertCount(1, self::hashHeaders($signed->armor()));
    }

    public function testMixedSignaturesListOnlyTheV4Hash()
    {
        $v4 = self::v4Key();
        $v6 = self::v6Key();
        $signed = OpenPGP::signCleartext("Hello", [$v4, $v6]);
        $this->assertCount(2, $signed->getSignature()->getPackets());
        $armored = $signed->armor();
        $this->assertSame(self::v4HashNames($signed), self::hashHeaders($armored));
        $this->assertCount(1, self::hashHeaders($armored));
        $read = OpenPGP::readSignedMessage($armored);
        foreach ($read->verify([$v4->toPublic(), $v6->toPublic()]) as $verification) {
            $this->assertTrue($verification->isVerified());
        }
    }
}
