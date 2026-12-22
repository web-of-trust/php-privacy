<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\KeyType;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\PublicKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for key material that phpseclib does not load as a key.
 * Reading such a key packet fails with an UnexpectedValueException of this
 * library, as for any other malformed key packet, and no exception of
 * phpseclib comes out of it. Whether phpseclib or this library notices the
 * fault first depends on the version of phpseclib.
 */
class KeyMaterialNotAKeyTest extends OpenPGPTestCase
{
    /**
     * Whether reading the bytes is accepted or rejected as malformed; any
     * other exception fails the test.
     */
    private static function readsOrRejects(callable $fn): bool
    {
        try {
            $fn();
        } catch (\UnexpectedValueException) {
        }
        return true;
    }

    /**
     * A version 4 RSA key packet with the given modulus and exponent.
     */
    private static function rsaKeyPacket(string $n, string $e): string
    {
        $mpi = fn(string $v) => pack("n", 8 * strlen($v) - 8 + strlen(decbin(ord($v[0])))) . $v;
        return "\x04" . pack("N", 1700000000) . "\x01" . $mpi($n) . $mpi($e);
    }

    public function testExponentNotSmallerThanModulusIsReadOrRejected()
    {
        $n = OpenPGP::generateKey(["R <r@example.com>"], "pw", KeyType::Rsa)
            ->toPublic()->getKeyPacket()->getKeyMaterial()->getModulus()->toBytes();
        // An exponent one octet longer than the modulus is larger than it.
        $packet = self::rsaKeyPacket($n, "\x01" . str_repeat("\x00", strlen($n) - 1) . "\x01");
        $this->assertTrue(self::readsOrRejects(fn() => PublicKey::fromBytes($packet)));
    }
}
