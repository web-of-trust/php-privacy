<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{
    HashAlgorithm,
    KeyFlag,
    KeyType,
    RevocationReasonTag,
    SignatureType,
};
use OpenPGP\Key\PublicKey;
use OpenPGP\Message\Signature as MessageSignature;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList, Signature};
use OpenPGP\Packet\Signature\{
    KeyFlags,
    RevocationReason,
    SignatureExpirationTime,
};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a primary key whose user ID (B) or which itself (C)
 * is revoked for a month by revocations that expire: a signature made
 * while the revocation was in force is not verified, signatures made
 * before and after are.
 */
class TemporaryValidityTest extends OpenPGPTestCase
{
    const MESSAGE = "Hello World :)";
    const MONTH = 28 * 24 * 3600;
    const TWO_WEEKS = 14 * 24 * 3600;

    private static function at(int $timestamp): \DateTimeImmutable
    {
        return (new \DateTimeImmutable())->setTimestamp($timestamp);
    }

    public function testSignatureCountsOnlyWhileTheKeyIsValid()
    {
        $t1 = time() - 4 * self::MONTH;
        $t2 = $t1 + self::MONTH;
        $t3 = $t1 + 2 * self::MONTH;
        $key = OpenPGP::generateKey(
            ["bob <bob@example.org>"],
            "password",
            KeyType::Curve25519,
            time: self::at($t1),
        )->decrypt("password");
        $secret = $key->getKeyPacket();
        $primary = $key->toPublic()->getKeyPacket();
        $userID = $key->getUsers()[0]->getUserIDPacket();
        $userBytes = $primary->getSignBytes() . $userID->getSignBytes();
        $flags = KeyFlags::fromFlags(KeyFlag::SignData->value);

        $binding = static fn(int $time, array $more = []) => Signature::createSignature(
            $secret,
            SignatureType::CertPositive,
            $userBytes,
            HashAlgorithm::Sha256,
            [$flags, ...$more],
            self::at($time),
        );
        $forAMonth = SignatureExpirationTime::fromTime(self::MONTH);
        $certificate = static fn(array $packets) => PublicKey::fromBytes(
            (new PacketList([$primary, $userID, ...$packets]))->encode()
        );
        $certificates = [
            // B: the user ID is revoked at t2 for a month.
            "B" => $certificate([
                $binding($t1),
                Signature::createSignature(
                    $secret,
                    SignatureType::CertRevocation,
                    $userBytes,
                    HashAlgorithm::Sha256,
                    [
                        RevocationReason::fromRevocation(
                            RevocationReasonTag::UserIDInvalid,
                            "Temporary suspension",
                        ),
                        $forAMonth,
                    ],
                    self::at($t2),
                ),
            ]),
            // C: the key is revoked at t2 for a month.
            "C" => $certificate([
                $binding($t1),
                Signature::createSignature(
                    $secret,
                    SignatureType::KeyRevocation,
                    $primary->getSignBytes(),
                    HashAlgorithm::Sha256,
                    [
                        RevocationReason::fromRevocation(
                            RevocationReasonTag::KeyRetired,
                            "Temporary suspension",
                        ),
                        $forAMonth,
                    ],
                    self::at($t2),
                ),
            ]),
        ];

        $signatureAt = static fn(int $time) => new MessageSignature(
            new PacketList([
                Signature::createSignature(
                    $secret,
                    SignatureType::Binary,
                    self::MESSAGE,
                    HashAlgorithm::Sha256,
                    [],
                    self::at($time),
                ),
            ])
        );
        $expected = [
            "before t1" => [$t1 - self::TWO_WEEKS, false],
            "between t1 and t2" => [$t1 + self::TWO_WEEKS, true],
            "between t2 and t3" => [$t2 + self::TWO_WEEKS, false],
            "after t3" => [$t3 + self::TWO_WEEKS, true],
        ];
        $result = [];
        $want = [];
        foreach ($certificates as $name => $cert) {
            foreach ($expected as $when => [$time, $verified]) {
                $verifications = $signatureAt($time)->verify(
                    [$cert],
                    new LiteralData(self::MESSAGE),
                );
                $result["{$name}, {$when}"] = $verifications[0]->isVerified();
                $want["{$name}, {$when}"] = $verified;
            }
        }
        $this->assertSame($want, $result);
    }
}
