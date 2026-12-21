<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Enum\{HashAlgorithm, KeyType, SignatureType};
use OpenPGP\Packet\Signature;
use OpenPGP\Packet\Signature\{IssuerKeyId, SignatureCreationTime};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for signatures over MD5, SHA-1 and RIPEMD-160
 * (RFC 9580, sections 5.2.5 and 9.5).
 *
 * The cutoff dates are those of the standard policy of Sequoia PGP.
 * The library does not create such signatures, so they are built here
 * from its primitives.
 */
class WeakHashSignatureTest extends OpenPGPTestCase
{
    const DATA = "Hello, world!";

    private static ?SecretKeyPacketInterface $secretKey = null;

    private static function secretKey(): SecretKeyPacketInterface
    {
        if (self::$secretKey === null) {
            self::$secretKey = OpenPGP::generateKey(
                ["Weak hash <weak@example.com>"],
                "password",
                KeyType::Rsa,
            )->getSecretKeyPacket();
        }
        return self::$secretKey;
    }

    /**
     * A v4 signature of the given type and hash over self::DATA,
     * made with the library's own RSA primitive.
     */
    private static function signature(
        SignatureType $type,
        HashAlgorithm $hash,
    ): Signature {
        $key = self::secretKey();
        $hashed = [
            SignatureCreationTime::fromTime(new \DateTime("2010-01-01")),
            IssuerKeyId::fromKeyId($key->getKeyId()),
        ];
        $empty = new Signature(
            4,
            $type,
            $key->getKeyAlgorithm(),
            $hash,
            "\0\0",
            "",
            "",
            $hashed,
        );
        $trailer = $empty->getSignatureData();
        $message =
            self::DATA . $trailer . "\x04\xff" . pack("N", strlen($trailer));
        return new Signature(
            4,
            $type,
            $key->getKeyAlgorithm(),
            $hash,
            substr($hash->hash($message), 0, 2),
            "",
            $key->getSecretKeyMaterial()->sign($hash, $message),
            $hashed,
        );
    }

    private static function verifiedAt(
        Signature $signature,
        string $time,
    ): string {
        try {
            return $signature->verify(
                self::secretKey()->getPublicKey(),
                self::DATA,
                new \DateTimeImmutable($time),
            )
                ? "verified"
                : "not verified";
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        }
    }

    public function testCutoffKeysAreHashAlgorithmValues()
    {
        $keys = [
            HashAlgorithm::Md5->value,
            HashAlgorithm::Sha1->value,
            HashAlgorithm::Ripemd160->value,
        ];
        $this->assertSame($keys, array_keys(Signature::COLLISION_RESISTANCE_CUTOFFS));
        $this->assertSame($keys, array_keys(Signature::SECOND_PRE_IMAGE_RESISTANCE_CUTOFFS));
    }

    public function testDocumentSignatures()
    {
        // Collision resistance: MD5 until 1997-02-01,
        // SHA-1 and RIPEMD-160 until 2013-02-01.
        $expected = [
            [HashAlgorithm::Md5, "1997-01-31 23:59:59 UTC", "1997-02-01"],
            [HashAlgorithm::Sha1, "2013-01-31 23:59:59 UTC", "2013-02-01"],
            [HashAlgorithm::Ripemd160, "2013-01-31 23:59:59 UTC", "2013-02-01"],
        ];
        foreach ($expected as [$hash, $before, $cutoff]) {
            $signature = self::signature(SignatureType::Binary, $hash);
            $this->assertSame("verified", self::verifiedAt($signature, $before));
            $this->assertSame(
                "Hash algorithm {$hash->name} is not accepted for this signature since {$cutoff}.",
                self::verifiedAt($signature, "{$cutoff} 00:00:00 UTC"),
            );
            $this->assertStringStartsWith(
                "Hash algorithm {$hash->name} is not accepted",
                self::verifiedAt($signature, "now"),
            );
        }

        // SHA-256 is not affected.
        $signature = self::signature(SignatureType::Binary, HashAlgorithm::Sha256);
        $this->assertSame("verified", self::verifiedAt($signature, "now"));
    }

    public function testSubkeyBindingSignatures()
    {
        // Second pre-image resistance: SHA-1 until 2023-02-01.
        $signature = self::signature(
            SignatureType::SubkeyBinding,
            HashAlgorithm::Sha1,
        );
        $this->assertSame(
            "verified",
            self::verifiedAt($signature, "2023-01-31 23:59:59 UTC"),
        );
        $this->assertStringStartsWith(
            "Hash algorithm Sha1 is not accepted",
            self::verifiedAt($signature, "2023-02-01 00:00:00 UTC"),
        );
    }

    public function testRevocationSignatures()
    {
        // Seven years and two days of tolerance after the cutoff of the
        // second pre-image list: a SHA-1 key revocation and a SHA-1
        // certification revocation until 2030-02-01.
        $signature = self::signature(
            SignatureType::KeyRevocation,
            HashAlgorithm::Sha1,
        );
        $this->assertSame(
            "verified",
            self::verifiedAt($signature, "2030-01-31 23:59:59 UTC"),
        );
        $this->assertSame(
            "Hash algorithm Sha1 is not accepted for this signature since 2030-02-01.",
            self::verifiedAt($signature, "2030-02-01 00:00:00 UTC"),
        );

        $signature = self::signature(
            SignatureType::CertRevocation,
            HashAlgorithm::Sha1,
        );
        $this->assertSame(
            "verified",
            self::verifiedAt($signature, "2030-01-31 23:59:59 UTC"),
        );
        $this->assertSame(
            "verified",
            self::verifiedAt($signature, "now"),
        );
        $this->assertStringStartsWith(
            "Hash algorithm Sha1 is not accepted",
            self::verifiedAt($signature, "2030-02-01 00:00:00 UTC"),
        );
    }
}
