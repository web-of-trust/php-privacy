<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Common\Config;
use OpenPGP\Contracts\Packet\{KeyPacketInterface, SecretKeyPacketInterface};
use OpenPGP\Enum\{EcAlgorithm, HashAlgorithm, KeyType, SignatureType, SymmetricAlgorithm};
use OpenPGP\Key\PublicKey;
use OpenPGP\Packet\{PacketList, Signature};
use OpenPGP\Packet\Signature\{
    Features,
    IssuerFingerprint,
    IssuerKeyId,
    KeyExpirationTime,
    KeyFlags,
    PreferredSymmetricAlgorithms,
};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the verification of self-signatures.
 */
class SelfSignatureVerificationTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // The keys below are version 4 keys; do not depend on the preset
        // another test may have left behind.
        Config::presetRFC4880();
    }

    /**
     * A signature packet that names the given key as its issuer but was
     * made with another key, so it does not verify.
     */
    private static function signatureNotByIssuer(
        KeyPacketInterface $issuer,
        SecretKeyPacketInterface $other,
        SignatureType $type,
        string $data,
        array $subpackets,
    ): Signature {
        return Signature::createSignature(
            $other,
            $type,
            $data,
            HashAlgorithm::Sha256,
            [
                ...$subpackets,
                IssuerFingerprint::fromKeyPacket($issuer),
                IssuerKeyId::fromKeyID($issuer->getKeyID()),
            ],
            new \DateTime("+1 hour"),
        );
    }

    private static function insertAfter(
        array $packets,
        callable $anchor,
        Signature $new,
    ): PublicKey {
        $out = [];
        $done = false;
        foreach ($packets as $packet) {
            $out[] = $packet;
            if (!$done && $anchor($packet)) {
                $out[] = $new;
                $done = true;
            }
        }
        return new PublicKey(new PacketList($out));
    }

    private static function usage(PublicKey $public, $privateKey): array
    {
        return [
            "ciphers" => array_map(
                fn($s) => $s->name,
                $public->getPreferredSymmetrics(),
            ),
            "aead" => $public->aeadSupported(),
            "session key" => OpenPGP::generateSessionKey([$public])
                ->getSymmetric()->name,
            "verified" => count(
                OpenPGP::signCleartext("hello", [$privateKey])->verify([
                    $public,
                ]),
            ),
        ];
    }

    public function testCertificationThatDoesNotVerifyIsNotUsed()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $other = OpenPGP::generateKey(
            ["Bob <bob@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $public = $key->toPublic();
        $primary = $public->getKeyPacket();
        $userID = $public->getUsers()[0]->getUserIDPacket();
        $signature = self::signatureNotByIssuer(
            $primary,
            $other->getSecretKeyPacket(),
            SignatureType::CertGeneric,
            $primary->getSignBytes() . $userID->getSignBytes(),
            [
                new PreferredSymmetricAlgorithms(
                    SymmetricAlgorithm::Blowfish->value,
                ),
                Features::fromFeatures(0),
                KeyFlags::fromFlags(0x0c),
                KeyExpirationTime::fromTime(0),
            ],
        );
        $changed = self::insertAfter(
            $public->getPacketList()->getPackets(),
            fn($p) => $p instanceof Signature && $p->isCertification(),
            $signature,
        );

        $this->assertSame(
            self::usage($public, $key),
            self::usage($changed, $key),
        );
        $this->assertSame(
            $public->getUsers()[0]->getLatestSelfCertification()->toBytes(),
            $changed->getUsers()[0]->getLatestSelfCertification()->toBytes(),
        );
    }

    public function testSubkeyBindingThatDoesNotVerifyIsNotUsed()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $other = OpenPGP::generateKey(
            ["Bob <bob@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $public = $key->toPublic();
        $primary = $public->getKeyPacket();
        $subkey = $public->getSubkeys()[0]->getKeyPacket();
        $signature = self::signatureNotByIssuer(
            $primary,
            $other->getSecretKeyPacket(),
            SignatureType::SubkeyBinding,
            $primary->getSignBytes() . $subkey->getSignBytes(),
            [KeyFlags::fromFlags(0x01), KeyExpirationTime::fromTime(1)],
        );
        $changed = self::insertAfter(
            $public->getPacketList()->getPackets(),
            fn($p) => $p instanceof Signature && $p->isSubkeyBinding(),
            $signature,
        );

        $this->assertTrue($changed->getSubkeys()[0]->isEncryptionKey());
        $this->assertSame(
            $public->getSubkeys()[0]->getLatestBindingSignature()->toBytes(),
            $changed->getSubkeys()[0]->getLatestBindingSignature()->toBytes(),
        );
        $this->assertSame(
            self::usage($public, $key),
            self::usage($changed, $key),
        );
    }

    public function testCertificateWithOnlyValidSignaturesIsUnchanged()
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.org>"],
            "password",
            KeyType::Rsa,
        )->decrypt("password");
        $armored = $key->toPublic()->armor();
        $read = OpenPGP::readPublicKey($armored);
        $this->assertSame(
            $key->toPublic()->getPacketList()->encode(),
            $read->getPacketList()->encode(),
        );
        $this->assertCount(1, $read->getUsers());
        $this->assertCount(1, $read->getSubkeys());
    }
}
