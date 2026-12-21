<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\{EcAlgorithm, HashAlgorithm, KeyType, LiteralFormat, SignatureType};
use OpenPGP\Key\PublicKey;
use OpenPGP\Message\Signature as MessageSignature;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList, Signature, SignatureSubpacket};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for elements a parser does not know.
 */
class UnknownElementsTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // The keys below are version 4 keys; do not depend on the preset
        // another test may have left behind.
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

    private static function packet(int $tag, string $body): string
    {
        return chr(0xc0 | $tag) . chr(strlen($body)) . $body;
    }

    public function testNonCriticalPacketTypeIsIgnored(): void
    {
        $public = self::key()->toPublic();
        $bytes = $public->getPacketList()->encode();

        foreach ([40, 60, 63] as $tag) {
            $loaded = PublicKey::fromBytes($bytes . self::packet($tag, "x"));
            $this->assertSame(
                $public->getFingerprint(),
                $loaded->getFingerprint(),
            );
            $this->assertSame(
                count($public->getPacketList()),
                count($loaded->getPacketList()),
            );
        }
    }

    public function testCriticalPacketTypeIsRejected(): void
    {
        $bytes = self::key()->toPublic()->getPacketList()->encode();
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Unknown critical packet type 39.");
        PublicKey::fromBytes($bytes . self::packet(39, "x"));
    }

    public function testSubkeyOfUnknownAlgorithmIsIgnoredWithItsSignatures(): void
    {
        $private = self::key();
        $public = $private->toPublic();
        $subkey = $public->getSubkeys()[0];

        // A revocation of the known subkey placed after the unknown subkey:
        // it belongs to the unknown subkey's position, so it must not
        // attach to the known subkey before it.
        $revocation = Signature::createSubkeyRevocation(
            $private->getSecretKeyPacket(),
            $public->getKeyPacket(),
            $subkey->getKeyPacket(),
        );
        $unknown = self::packet(
            14,
            "\x04" . pack("N", time()) . "\x63" . "abc",
        );
        $bytes = $public->getPacketList()->encode() .
            $unknown .
            $revocation->encode();

        $loaded = PublicKey::fromBytes($bytes);
        $this->assertSame(
            $public->getFingerprint(),
            $loaded->getFingerprint(),
        );
        $this->assertCount(1, $loaded->getSubkeys());
        $this->assertSame(
            $subkey->getFingerprint(),
            $loaded->getSubkeys()[0]->getFingerprint(),
        );
        $this->assertFalse($loaded->getSubkeys()[0]->isRevoked());

        // Counter-check: the same revocation right after the known subkey
        // does revoke it.
        $packets = [];
        foreach ($public->getPacketList() as $packet) {
            $packets[] = $packet;
        }
        $packets[] = $revocation;
        $revoked = new PublicKey(new PacketList($packets));
        $this->assertTrue($revoked->getSubkeys()[0]->isRevoked());
    }

    public function testArmorPrecededByTextIsRead(): void
    {
        $public = self::key()->toPublic();
        foreach (
            [
                "My key:\n\n",
                "Note: see below\n",
                "My key:\r\n\r\n",
            ]
            as $prefix
        ) {
            $loaded = OpenPGP::readPublicKey($prefix . $public->armor());
            $this->assertSame(
                $public->getFingerprint(),
                $loaded->getFingerprint(),
            );
        }
    }

    public function testUnknownNonCriticalSubpacketIsIgnored(): void
    {
        $private = self::key();
        $signature = Signature::createSignature(
            $private->getSecretKeyPacket(),
            SignatureType::Binary,
            "x",
            HashAlgorithm::Sha256,
            [new SignatureSubpacket(100, "private use")],
        );

        $parsed = Signature::fromBytes($signature->toBytes());
        $types = array_map(
            static fn($subpacket) => $subpacket->getType(),
            $parsed->getHashedSubpackets(),
        );
        $this->assertContains(100, $types);

        $verifications = (new MessageSignature(
            new PacketList([$parsed]),
        ))->verify(
            [$private->toPublic()],
            new LiteralData("x", LiteralFormat::Binary),
        );
        $this->assertCount(1, $verifications);
        $this->assertTrue($verifications[0]->isVerified());
    }

    public function testUnknownCriticalSubpacketIsRejected(): void
    {
        $key = self::key();
        $signature = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::Binary,
            "x",
            HashAlgorithm::Sha256,
            [new SignatureSubpacket(100, "private use", true)],
        );
        // The signature is read, so that the packets around it stay
        // readable, and it is in error when verified.
        $read = Signature::fromBytes($signature->toBytes());
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(
            "Signature has a critical subpacket of type 100 that is not understood.",
        );
        $read->verify($key->toPublic()->getKeyPacket(), "x");
    }
}
