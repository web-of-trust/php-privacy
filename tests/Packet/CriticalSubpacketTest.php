<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\Packet\SubpacketInterface;
use OpenPGP\Enum\{EcAlgorithm, HashAlgorithm, KeyType, LiteralFormat, SignatureType};
use OpenPGP\Message\Signature as MessageSignature;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList, Signature, SignatureSubpacket};
use OpenPGP\Packet\Signature\{NotationData, SignerUserID};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for critical signature subpackets (RFC 9580, section 5.2.3.7).
 */
class CriticalSubpacketTest extends OpenPGPTestCase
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

    /**
     * Sign "data" with one extra hashed subpacket, read the signature back
     * from its bytes and verify it the way a recipient does.
     */
    private static function verifyWith(
        PrivateKeyInterface $key,
        SubpacketInterface $subpacket,
    ): bool {
        $signature = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::Binary,
            "data",
            HashAlgorithm::Sha256,
            [$subpacket],
        );
        $read = Signature::fromBytes($signature->toBytes());
        $verifications = (new MessageSignature(
            new PacketList([$read]),
        ))->verify(
            [$key->toPublic()],
            new LiteralData("data", LiteralFormat::Binary),
        );
        return count($verifications) === 1 && $verifications[0]->isVerified();
    }

    public function testCriticalNotationIsNotUnderstood(): void
    {
        $key = self::key();
        $this->assertFalse(
            self::verifyWith(
                $key,
                NotationData::fromNotation("rule@example.org", "v", true, true),
            ),
        );
    }

    public function testCriticalReservedSubpacketIsNotUnderstood(): void
    {
        $key = self::key();
        $this->assertFalse(
            self::verifyWith($key, new SignatureSubpacket(10, "xx", true)),
        );
    }

    public function testNonCriticalNotationIsIgnored(): void
    {
        $key = self::key();
        $this->assertTrue(
            self::verifyWith(
                $key,
                NotationData::fromNotation("rule@example.org", "v", true),
            ),
        );
    }

    public function testCriticalSubpacketTheLibraryKnowsIsAccepted(): void
    {
        $key = self::key();
        $this->assertTrue(
            self::verifyWith(
                $key,
                new SignerUserID("Alice <alice@example.com>", true),
            ),
        );
    }
}
