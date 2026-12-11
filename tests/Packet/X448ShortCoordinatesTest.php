<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\Packet\PublicKeyEncryptedSessionKey;
use OpenPGP\Packet\SecretSubkey;
use OpenPGP\Packet\Key\SessionKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for an X448 key whose public key material ends with a
 * zero octet. phpseclib returns the coordinates of such a key, loaded
 * from its secret, as 55 octets instead of 56.
 */
class X448ShortCoordinatesTest extends OpenPGPTestCase
{
    // A throwaway version 6 X448 secret subkey packet, not protected. Its
    // public key material ends with a zero octet.
    const SUBKEY = [
        "066b1a94401a0000003831a6ef425938159bac9617650c6602e88bd84160025c",
        "3b5368da74c11c728e3e58e9a47eb1f5c11e9d3e7517be3f7a1c1528e5adfef7",
        "9f0000b05bf96e28b0f8c97cb28dd4a84ecab2f4341f39f53f9025afaa9c8ea1",
        "a35759048a225ab8a6e2fbb40ba55f4d4496b0c7a7825074215198",
    ];

    // PKESK packets of version 3 and 6 to this subkey; the session key is
    // sixteen octets of 0x11 for AES-128. They were checked against an
    // X448, HKDF-SHA512 and AES key wrap that does not use this library.
    const PKESK_V3 = [
        "032973f9596a8992d91a561b0d90c77b1fb31b8a304c2b56ed2f47d0226a7eb3",
        "be542237ba7a4b88675a58be346153b3fb76a8759c618ebe019a64aed801878b",
        "a53b190768f1c4ec7f92f45dbe25d63931193ee428b33f6a5b768d6f",
    ];

    const PKESK_V6 = [
        "0621062973f9596a8992d902516efc52598f593ff8222f695eccf7fd39df625c",
        "3897901ab1d7db3b2b6f02c9a46739a240627c7fbd05ca833b94e4344c72d3e8",
        "a828fae9610faa4b2669c96e993d5a78610246998510d7282d80ff1a18e26886",
        "5da54b0e6527b55535883dfba56ed9fbdf9578af87",
    ];

    public function testSessionKeyEncryptedToSecretKeyPacketDecrypts(): void
    {
        $subkey = self::subkey();
        foreach (
            [
                PublicKeyEncryptedSessionKey::VERSION_3,
                PublicKeyEncryptedSessionKey::VERSION_6,
            ]
            as $version
        ) {
            $sessionKey = SessionKey::produceKey(SymmetricAlgorithm::Aes128);
            $pkesk = PublicKeyEncryptedSessionKey::fromBytes(
                PublicKeyEncryptedSessionKey::encryptSessionKey(
                    $subkey,
                    $sessionKey,
                    $version,
                )->toBytes(),
            )->decrypt($subkey);
            $this->assertSame(
                $sessionKey->getEncryptionKey(),
                $pkesk->getSessionKey()->getEncryptionKey(),
            );
        }
    }

    public function testKnownPkeskDecrypts(): void
    {
        $subkey = self::subkey();
        foreach ([self::PKESK_V3, self::PKESK_V6] as $hex) {
            $pkesk = PublicKeyEncryptedSessionKey::fromBytes(
                hex2bin(implode($hex)),
            )->decrypt($subkey);
            $this->assertSame(
                str_repeat("\x11", 16),
                $pkesk->getSessionKey()->getEncryptionKey(),
            );
        }
    }

    private static function subkey(): SecretSubkey
    {
        return SecretSubkey::fromBytes(hex2bin(implode(self::SUBKEY)));
    }
}
