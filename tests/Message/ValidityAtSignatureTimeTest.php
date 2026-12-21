<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Contracts\Key\{KeyInterface, PrivateKeyInterface};
use OpenPGP\Contracts\Message\SignatureInterface;
use OpenPGP\Enum\{
    EcAlgorithm,
    HashAlgorithm,
    KeyFlag,
    KeyType,
    RevocationReasonTag,
    SignatureType,
};
use OpenPGP\Key\PublicKey;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, Signature};
use OpenPGP\Packet\Signature\{KeyFlags, SignatureExpirationTime};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the validity of the signing key at the time a
 * signature was made: a soft revocation (superseded, retired) keeps the
 * older signatures valid, a hard one (any other reason) does not (RFC 9580, section
 * 5.2.3.31); a user ID whose self-certification had expired at that time
 * does not make the key valid (section 5.2.3.18).
 */
class ValidityAtSignatureTimeTest extends OpenPGPTestCase
{
    public function testSoftRevocationKeepsOlderSignatures(): void
    {
        foreach (
            [RevocationReasonTag::KeySuperseded, RevocationReasonTag::KeyRetired]
            as $reason
        ) {
            $key = self::key();
            $before = self::sign($key, "-2 hours");
            $after = self::sign($key, "-30 minutes");
            $revoked = $key->toPublic()->revokeBy(
                $key,
                "",
                $reason,
                new \DateTime("-1 hour"),
            );
            $this->assertSame(
                [true, false],
                [self::verified($before, $revoked), self::verified($after, $revoked)],
                $reason->name,
            );
        }
    }

    public function testHardRevocationRejectsAllSignatures(): void
    {
        foreach (
            [
                RevocationReasonTag::KeyCompromised,
                RevocationReasonTag::UserIDInvalid,
                null,
            ]
            as $reason
        ) {
            $key = self::key();
            $before = self::sign($key, "-2 hours");
            $revoked = $key->toPublic()->revokeBy(
                $key,
                "",
                $reason,
                new \DateTime("-1 hour"),
            );
            $this->assertFalse(
                self::verified($before, $revoked),
                $reason?->name ?? "no reason",
            );
            // also with a time of verification before the revocation
            $this->assertFalse(
                self::verified($before, $revoked, new \DateTime("-90 minutes")),
                ($reason?->name ?? "no reason") . ", verified before",
            );
        }
    }

    public function testUserIdNotBoundAtTheTimeOfTheSignature(): void
    {
        $key = self::key();
        $public = $key->toPublic()->getPacketList()->getPackets();
        $userID = $key->getPrimaryUser()->getUserIDPacket();
        $certify = static fn(string $at, array $subpackets) => Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::CertPositive,
            implode([
                $key->getSecretKeyPacket()->getSignBytes(),
                $userID->getSignBytes(),
            ]),
            HashAlgorithm::Sha256,
            [
                KeyFlags::fromFlags(
                    KeyFlag::CertifyKeys->value | KeyFlag::SignData->value,
                ),
                ...$subpackets,
            ],
            new \DateTime($at),
        );
        // bound for one hour from -3 hours, then again from -1 hour
        $cert = PublicKey::fromBytes(
            (new PacketList([
                $public[0],
                $userID,
                $certify("-3 hours", [SignatureExpirationTime::fromTime(3600)]),
                $certify("-1 hour", []),
            ]))->encode(),
        );
        $this->assertSame(
            [true, false, true],
            [
                self::verified(self::sign($key, "-150 minutes"), $cert),
                self::verified(self::sign($key, "-90 minutes"), $cert),
                self::verified(self::sign($key, "-30 minutes"), $cert),
            ],
        );
    }

    private static function key(): PrivateKeyInterface
    {
        return OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["validity <validity@example.org>"],
                "password",
                KeyType::Ecc,
                curve: EcAlgorithm::Ed25519,
                time: new \DateTime("-4 hours"),
            )->armor(),
            "password",
        );
    }

    private static function sign(
        PrivateKeyInterface $key,
        string $at,
    ): SignatureInterface {
        return OpenPGP::createLiteralMessage("Hello")->signDetached(
            [$key],
            time: new \DateTime($at),
        );
    }

    private static function verified(
        SignatureInterface $signature,
        KeyInterface $key,
        ?\DateTimeInterface $time = null,
    ): bool {
        return $signature->verify(
            [$key],
            OpenPGP::createLiteralMessage("Hello")->getLiteralData(),
            $time,
        )[0]->isVerified();
    }
}
