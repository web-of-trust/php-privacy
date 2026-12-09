<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\{KeyAlgorithm, KeyType, KeyVersion};
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PublicKey, PublicSubkey, SecretKey};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for RFC 9580, section 5.5.4: the fingerprint is computed
 * over the key packet as received. A key packet whose octets this library
 * would write differently (octets after the key material, an MPI with a
 * leading zero octet, a version 6 key material count that does not match)
 * is rejected instead of being read with a fingerprint of other octets.
 */
class KeyPacketAsReceivedTest extends OpenPGPTestCase
{
    private static function rejected(callable $fn): bool
    {
        try {
            $fn();
            return false;
        } catch (\UnexpectedValueException) {
            return true;
        }
    }

    public function testFingerprintCoversTheOctetsAsReceived()
    {
        $v4 = OpenPGP::generateKey(["R <r@example.com>"], "pw")
            ->toPublic()->getKeyPacket()->toBytes();
        $v6 = OpenPGP::generateKey(
            ["R <r@example.com>"],
            "pw",
            KeyType::Curve25519,
        )->toPublic()->getKeyPacket()->toBytes();
        $this->assertSame(KeyVersion::V6->value, ord($v6[0]));
        $this->assertSame(
            sha1("\x99" . pack("n", strlen($v4)) . $v4),
            PublicKey::fromBytes($v4)->getFingerprint(true),
        );
        $this->assertSame(
            hash("sha256", "\x9b" . pack("N", strlen($v6)) . $v6),
            PublicKey::fromBytes($v6)->getFingerprint(true),
        );
    }

    public function testOctetsAfterTheKeyMaterialAreRejected()
    {
        $key = OpenPGP::generateKey(["R <r@example.com>"], "pw")->toPublic();
        $primary = $key->getKeyPacket()->toBytes();
        $subkey = $key->getSubkeys()[0]->getKeyPacket()->toBytes();
        $this->assertFalse(self::rejected(fn() => PublicKey::fromBytes($primary)));
        $this->assertTrue(
            self::rejected(fn() => PublicKey::fromBytes($primary . "TRAILING"))
        );
        $this->assertFalse(self::rejected(fn() => PublicSubkey::fromBytes($subkey)));
        $this->assertTrue(
            self::rejected(fn() => PublicSubkey::fromBytes($subkey . "\x00"))
        );
    }

    public function testMpiWithLeadingZeroOctetIsRejected()
    {
        $secret = OpenPGP::generateKey(
            ["R <r@example.com>"],
            "pw",
            KeyType::Rsa,
        )->getKeyPacket();
        $public = $secret->getPublicKey()->toBytes();
        $this->assertSame(KeyAlgorithm::RsaEncryptSign->value, ord($public[5]));
        // version (1), creation time (4), algorithm (1), then the MPI of n.
        $bits = unpack("n", substr($public, 6, 2))[1];
        $padded = implode([
            substr($public, 0, 6),
            pack("n", $bits + 8),
            "\x00",
            substr($public, 8),
        ]);
        $this->assertFalse(self::rejected(fn() => PublicKey::fromBytes($public)));
        $this->assertTrue(self::rejected(fn() => PublicKey::fromBytes($padded)));

        $secretBytes = $secret->toBytes();
        $paddedSecret = $padded . substr($secretBytes, strlen($public));
        $this->assertFalse(
            self::rejected(fn() => SecretKey::fromBytes($secretBytes))
        );
        $this->assertTrue(
            self::rejected(fn() => SecretKey::fromBytes($paddedSecret))
        );
    }

    public function testVersion6KeyMaterialCountMustMatch()
    {
        $public = OpenPGP::generateKey(
            ["R <r@example.com>"],
            "pw",
            KeyType::Curve25519,
        )->toPublic()->getKeyPacket()->toBytes();
        // version (1), creation time (4), algorithm (1), count (4).
        $count = unpack("N", substr($public, 6, 4))[1];
        $this->assertSame(strlen($public) - 10, $count);
        $wrong = substr($public, 0, 6) . pack("N", $count + 1) . substr($public, 10);
        $this->assertFalse(self::rejected(fn() => PublicKey::fromBytes($public)));
        $this->assertTrue(self::rejected(fn() => PublicKey::fromBytes($wrong)));
    }
}
