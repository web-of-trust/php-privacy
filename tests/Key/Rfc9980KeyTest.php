<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for OpenPGP Rfc9980 key.
 */
class Rfc9980KeyTest extends OpenPGPTestCase
{
    public function testEd25519withMLKEM768X25519v4PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/Ed25519withMLKEM768X25519v4PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "342e5db2de345215cb2c944f7102ffed3b9cf12d",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::Ed25519,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(4, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "e51dbfea51936988b5428fffa4f95f985ed61a51",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(4, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testEd25519withMLKEM768X25519v4PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/Ed25519withMLKEM768X25519v4PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "342e5db2de345215cb2c944f7102ffed3b9cf12d",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::Ed25519,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(4, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "e51dbfea51936988b5428fffa4f95f985ed61a51",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(4, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testEd25519withMLKEM768X25519v6PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/Ed25519withMLKEM768X25519v6PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::Ed25519,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testEd25519withMLKEM768X25519v6PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/Ed25519withMLKEM768X25519v6PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::Ed25519,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testMLDSA65Ed25519withMLKEM768X25519PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/MLDSA65Ed25519withMLKEM768X25519PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlDsa65Ed25519,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testMLDSA65Ed25519withMLKEM768X25519PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/MLDSA65Ed25519withMLKEM768X25519PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlDsa65Ed25519,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testMLDSA87Ed448withMLKEM1024X448PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/MLDSA87Ed448withMLKEM1024X448PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "0d7a8be1410cd68eed4845ab487b4b4cfaecd8ebad1a1166a84230499200ee20",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlDsa87Ed448,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "65090e147a8116ab7f62ab4ec7aae59d9e6532feb2af230c73cdc869fbc60c8f",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem1024X448,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testMLDSA87Ed448withMLKEM1024X448PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/MLDSA87Ed448withMLKEM1024X448PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "0d7a8be1410cd68eed4845ab487b4b4cfaecd8ebad1a1166a84230499200ee20",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlDsa87Ed448,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "65090e147a8116ab7f62ab4ec7aae59d9e6532feb2af230c73cdc869fbc60c8f",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem1024X448,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testSLHDSASHAKE128fwithMLKEM768X25519PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/SLHDSASHAKE128fwithMLKEM768X25519PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "d54e0307021169f7b88beb2b76e3aad0e114be1a8f982d74dba9ca51d03537f4",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake128f,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "d8875664256c382dd7f3a5ce05021088922811f5d0b1a1f8c7769944a51b7002",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testSLHDSASHAKE128fwithMLKEM768X25519PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/SLHDSASHAKE128fwithMLKEM768X25519PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "d54e0307021169f7b88beb2b76e3aad0e114be1a8f982d74dba9ca51d03537f4",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake128f,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "d8875664256c382dd7f3a5ce05021088922811f5d0b1a1f8c7769944a51b7002",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testSLHDSASHAKE128swithMLKEM768X25519PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/SLHDSASHAKE128swithMLKEM768X25519PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "eed4d13fc36c78e48276a93233339c4dd230fd5f6f5c5b82c63d5c0b5e361d92",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake128s,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "3e8745a4bb488779e0f32480fa23f8d0bfd8c2f49d7f74e957e1c2ffc2ef4bfc",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testSLHDSASHAKE128swithMLKEM768X25519PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/SLHDSASHAKE128swithMLKEM768X25519PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "eed4d13fc36c78e48276a93233339c4dd230fd5f6f5c5b82c63d5c0b5e361d92",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake128s,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "3e8745a4bb488779e0f32480fa23f8d0bfd8c2f49d7f74e957e1c2ffc2ef4bfc",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem768X25519,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testSLHDSASHAKE256swithMLKEM1024X448PrivateKey()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/SLHDSASHAKE256swithMLKEM1024X448PrivateKey.asc")
        );
        $this->assertTrue($privateKey->isPrivate());
        $this->assertTrue($privateKey->isDecrypted());
        $this->assertSame(
            "72fff84863aeba67f0d1d7691173247dd427533b9d7ee76011c6f77f2ce9fa7a",
            $privateKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake256s,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $privateKey->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertSame(
            "570a5bbab93169876a8240da35a1ada7ba8a640aabe3ab467c797214844df15f",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem1024X448,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $privateKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }

    public function testSLHDSASHAKE256swithMLKEM1024X448PublicKey()
    {
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/SLHDSASHAKE256swithMLKEM1024X448PublicKey.asc")
        );
        $this->assertFalse($publicKey->isPrivate());
        $this->assertSame(
            "72fff84863aeba67f0d1d7691173247dd427533b9d7ee76011c6f77f2ce9fa7a",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake256s,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(6, $publicKey->getVersion());

        $subkey = $publicKey->getSubKeys()[0];
        $this->assertSame(
            "570a5bbab93169876a8240da35a1ada7ba8a640aabe3ab467c797214844df15f",
            $subkey->getFingerprint(true)
        );
        $this->assertSame(
            KeyAlgorithm::MlKem1024X448,
            $subkey->getKeyAlgorithm()
        );
        $this->assertSame(6, $subkey->getVersion());
        $this->assertTrue($subkey->verify());

        $user = $publicKey->getUsers()[0];
        $this->assertSame(
            "PQC user (Test Key) <pqc-test-key@example.com>",
            $user->getUserID()
        );
        $this->assertTrue($user->verify());
    }
}
