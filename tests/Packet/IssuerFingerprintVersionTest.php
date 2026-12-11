<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\{HashAlgorithm, KeyType, SignatureType};
use OpenPGP\Message\Signature as SignatureMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, Signature};
use OpenPGP\Packet\Signature\IssuerFingerprint;
use OpenPGP\Tests\OpenPGPTestCase;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Testcase class for the version octet of the issuer fingerprint
 * subpacket (RFC 9580, section 5.2.3.35): if it does not match the
 * version of the signature, the signature is malformed.
 */
class IssuerFingerprintVersionTest extends OpenPGPTestCase
{
    public function testV4SignatureWithMatchingVersionOctet(): void
    {
        $key = self::key(KeyType::Ecc);
        $this->assertTrue(self::verify($key, 4)->isVerified());
    }

    public function testV4SignatureWithVersionOctet6(): void
    {
        $verification = self::verify(self::key(KeyType::Ecc), 6);
        $this->assertFalse($verification->isVerified());
        $this->assertStringContainsString(
            "malformed",
            $verification->getVerificationError(),
        );
    }

    public function testV4SignatureWithVersionOctet5(): void
    {
        $verification = self::verify(self::key(KeyType::Ecc), 5);
        $this->assertFalse($verification->isVerified());
    }

    public function testV6SignatureWithMatchingVersionOctet(): void
    {
        $key = self::key(KeyType::Curve25519);
        $this->assertTrue(self::verify($key, 6)->isVerified());
    }

    public function testV6SignatureWithVersionOctet4(): void
    {
        $verification = self::verify(self::key(KeyType::Curve25519), 4);
        $this->assertFalse($verification->isVerified());
        $this->assertStringContainsString(
            "malformed",
            $verification->getVerificationError(),
        );
    }

    public function testUnhashedFingerprintWithOtherVersionIsPassedOver(): void
    {
        $key = self::key(KeyType::Ecc);
        $keyPacket = $key->getSecretKeyPacket();
        $literal = OpenPGP::createLiteralMessage("Hello")->getLiteralData();
        $signed = Signature::createSignature(
            $keyPacket,
            SignatureType::Binary,
            $literal->getSignBytes(),
            HashAlgorithm::Sha256,
        );
        $signature = new \ReflectionProperty(Signature::class, "signature");
        $packet = new Signature(
            $signed->getVersion(),
            $signed->getSignatureType(),
            $signed->getKeyAlgorithm(),
            $signed->getHashAlgorithm(),
            $signed->getSignedHashValue(),
            $signed->getSalt(),
            $signature->getValue($signed),
            $signed->getHashedSubpackets(),
            [
                ...$signed->getUnhashedSubpackets(),
                new IssuerFingerprint(chr(6) . $keyPacket->getFingerprint()),
            ],
        );
        $verification = (new SignatureMessage(new PacketList([$packet])))
            ->verify([$key->toPublic()], $literal)[0];
        $this->assertTrue($verification->isVerified());
    }

    /**
     * Sign "Hello" with a second issuer fingerprint subpacket that names
     * the signing key with the given version octet, and verify.
     */
    private static function verify(PrivateKeyInterface $key, int $version)
    {
        $keyPacket = $key->getSecretKeyPacket();
        $literal = OpenPGP::createLiteralMessage("Hello")->getLiteralData();
        $packet = Signature::createSignature(
            $keyPacket,
            SignatureType::Binary,
            $literal->getSignBytes(),
            HashAlgorithm::Sha256,
            [
                new IssuerFingerprint(
                    chr($version) . $keyPacket->getFingerprint(),
                ),
            ],
        );
        return (new SignatureMessage(new PacketList([$packet])))
            ->verify([$key->toPublic()], $literal)[0];
    }

    private static function key(KeyType $type): PrivateKeyInterface
    {
        return OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["issuer <issuer@example.org>"],
                "password",
                $type,
            )->armor(),
            "password",
        );
    }
}
