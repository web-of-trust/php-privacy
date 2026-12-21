<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\Key\PublicKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a bundle of certificates of which one has a primary
 * key of an unknown version: the other certificates stay usable.
 */
class UnknownCertificateInBundleTest extends OpenPGPTestCase
{
    /**
     * The octet after the creation time of the unknown key: an algorithm
     * the library does not know (99), and one it knows but does not
     * support (21, Diffie-Hellman), which a reader of a version 4 key
     * would reject with another exception.
     */
    const ALGORITHMS = [99, 21];

    public function testUnknownCertificateIsLeftOut(): void
    {
        $cert = OpenPGP::generateKey(
            ["known <known@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->toPublic();
        $known = $cert->getPacketList()->encode();
        foreach (self::ALGORITHMS as $algorithm) {
            $unknown = self::unknown($algorithm);
            foreach ([$unknown . $known, $known . $unknown] as $bundle) {
                $keys = PublicKey::readPublicKeys($bundle, false);
                $this->assertCount(1, $keys, "algorithm {$algorithm}");
                $this->assertSame(
                    $cert->getFingerprint(),
                    $keys[0]->getFingerprint(),
                );
            }
        }
    }

    public function testBundleOfOnlyUnknownCertificatesIsRejected(): void
    {
        foreach (self::ALGORITHMS as $algorithm) {
            try {
                PublicKey::readPublicKeys(self::unknown($algorithm), false);
                $this->fail("A bundle of only unknown certificates was read.");
            } catch (\RuntimeException | \InvalidArgumentException $e) {
                $this->assertNotEmpty($e->getMessage());
            }
        }
    }

    /**
     * A certificate with a primary key packet of version 23 and a user Id,
     * made of fixed octets.
     */
    private static function unknown(int $algorithm): string
    {
        $key = chr(23) . pack("N", 1700000000) . chr($algorithm) .
            str_repeat("\x01", 40);
        $userId = "unknown <unknown@example.org>";
        return implode([
            "\xc6",
            chr(strlen($key)),
            $key,
            "\xcd",
            chr(strlen($userId)),
            $userId,
        ]);
    }
}
