<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\{Config, Helper};
use OpenPGP\Enum\{EcAlgorithm, KeyType, KeyVersion};
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PublicKeyEncryptedSessionKey, Signature};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for malformed MPIs in v6 packets. RFC 9580, section 3.2:
 * when parsing an MPI in a v6 key, signature or PKESK packet, the encoded
 * bit count must match the length of the value starting from its most
 * significant non-zero bit; otherwise the packet is rejected as malformed.
 */
class MalformedMpiTest extends OpenPGPTestCase
{
    private KeyVersion $preset;

    protected function setUp(): void
    {
        $this->preset = Config::presetRFC();
    }

    protected function tearDown(): void
    {
        $this->preset === KeyVersion::V6
            ? Config::v6KeyVersion()
            : Config::v4KeyVersion();
    }

    private static function p384Key(bool $v6)
    {
        $v6 ? Config::v6KeyVersion() : Config::v4KeyVersion();
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Secp384r1,
        )->decrypt("password");
    }

    /**
     * The three ways an MPI is malformed: the bit count one too small, one
     * too large, and the value padded with a leading zero octet.
     */
    private static function malform(string $material): array
    {
        $bits = Helper::bytesToShort($material);
        $value = substr($material, 2);
        return [
            "short" => pack("n", $bits - 1) . $value,
            "long" => pack("n", $bits + 1) . $value,
            "padded" => pack("n", $bits + 8) . "\x00" . $value,
        ];
    }

    private static function signaturePacket($key): Signature
    {
        return OpenPGP::signDetached(
            OpenPGP::createLiteralMessage("Hello World :)"),
            [$key],
        )->getPackets()[0];
    }

    private static function pkeskPacket($key): PublicKeyEncryptedSessionKey
    {
        foreach (
            OpenPGP::encrypt(
                OpenPGP::createLiteralMessage("Hello World :)"),
                [$key->toPublic()],
            )->getPacketList()
            as $packet
        ) {
            if ($packet instanceof PublicKeyEncryptedSessionKey) {
                return $packet;
            }
        }
        throw new \RuntimeException("No PKESK packet.");
    }

    private static function replaceMaterial(
        string $bytes,
        string $material,
        string $malformed,
    ): string {
        return substr($bytes, 0, strlen($bytes) - strlen($material)) .
            $malformed;
    }

    public function testWellFormedMpi()
    {
        $this->assertTrue(Helper::isWellFormedMPI("\x00\x01\x01"));
        $this->assertTrue(Helper::isWellFormedMPI("\x00\x09\x01\xff"));
        $this->assertTrue(Helper::isWellFormedMPI("\x00\x00"));
        $this->assertFalse(Helper::isWellFormedMPI("\x00\x02\x01"));
        $this->assertFalse(Helper::isWellFormedMPI("\x00\x09\x00\x01"));
        $this->assertFalse(Helper::isWellFormedMPI("\x00\x10\x01"));
        $this->assertFalse(Helper::isWellFormedMPI("\x00"));
    }

    public function testV6SignatureWithMalformedMpiIsRejected()
    {
        $key = self::p384Key(true);
        $packet = self::signaturePacket($key);
        $this->assertSame(6, $packet->getVersion());
        $bytes = $packet->toBytes();
        $material = $packet->getSignature();
        $this->assertSame($bytes, Signature::fromBytes($bytes)->toBytes());
        foreach (self::malform($material) as $case => $malformed) {
            try {
                Signature::fromBytes(
                    self::replaceMaterial($bytes, $material, $malformed),
                );
                $this->fail("A v6 signature with a $case MPI was read.");
            } catch (\UnexpectedValueException $e) {
                $this->assertStringContainsString("Malformed MPI", $e->getMessage());
            }
        }
    }

    public function testV6PkeskWithMalformedMpiIsRejected()
    {
        $key = self::p384Key(true);
        $packet = self::pkeskPacket($key);
        $this->assertSame(6, $packet->getVersion());
        $bytes = $packet->toBytes();
        $material = $packet->getSessionKeyCryptor()->toBytes();
        $this->assertSame(
            $bytes,
            PublicKeyEncryptedSessionKey::fromBytes($bytes)->toBytes(),
        );
        foreach (self::malform($material) as $case => $malformed) {
            try {
                PublicKeyEncryptedSessionKey::fromBytes(
                    self::replaceMaterial($bytes, $material, $malformed),
                );
                $this->fail("A v6 PKESK with a $case MPI was read.");
            } catch (\UnexpectedValueException $e) {
                $this->assertStringContainsString("Malformed MPI", $e->getMessage());
            }
        }
    }

    public function testV4SignatureIsNotChecked()
    {
        $key = self::p384Key(false);
        $packet = self::signaturePacket($key);
        $this->assertSame(4, $packet->getVersion());
        $bytes = $packet->toBytes();
        $material = $packet->getSignature();
        $malformed = self::malform($material)["padded"];
        $read = Signature::fromBytes(
            self::replaceMaterial($bytes, $material, $malformed),
        );
        $this->assertSame($malformed, $read->getSignature());
    }
}
