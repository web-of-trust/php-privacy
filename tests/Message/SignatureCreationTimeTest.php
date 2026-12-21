<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\{EcAlgorithm, HashAlgorithm, KeyType, LiteralFormat, SignatureType};
use OpenPGP\Message\Signature as MessageSignature;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList, Signature};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the creation time of a signature over data.
 */
class SignatureCreationTimeTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Config::presetRFC4880();
    }

    private static function key(
        ?\DateTimeInterface $createdAt = null,
    ): PrivateKeyInterface {
        return OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
            time: $createdAt ?? new \DateTime("-1 day"),
        )->decrypt("password");
    }

    private static function verifyAt(
        PrivateKeyInterface $key,
        \DateTimeInterface $signedAt,
        ?\DateTimeInterface $verifiedAt = null,
    ): bool {
        $signature = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::Binary,
            "data",
            HashAlgorithm::Sha256,
            [],
            $signedAt,
        );
        $verifications = (new MessageSignature(
            new PacketList([$signature]),
        ))->verify(
            [$key->toPublic()],
            new LiteralData("data", LiteralFormat::Binary),
            $verifiedAt,
        );
        return count($verifications) === 1 && $verifications[0]->isVerified();
    }

    public function testSignatureMadeNowVerifies(): void
    {
        $this->assertTrue(self::verifyAt(self::key(), new \DateTime()));
    }

    public function testSmallClockSkewIsTolerated(): void
    {
        $this->assertTrue(
            self::verifyAt(self::key(), new \DateTime("+10 minutes")),
        );
    }

    public function testSignatureFromTheFutureIsNotVerified(): void
    {
        $this->assertFalse(
            self::verifyAt(self::key(), new \DateTime("+1 day")),
        );
    }

    public function testSignatureOlderThanItsKeyIsNotVerified(): void
    {
        $this->assertFalse(
            self::verifyAt(self::key(), new \DateTime("-2 days")),
        );
    }

    public function testSignatureInTheSecondOfItsKeyVerifies(): void
    {
        // Creation times are whole seconds; a fraction must not matter.
        $key = self::key(new \DateTime("2025-01-01 12:00:00.900000"));
        $this->assertTrue(
            self::verifyAt($key, new \DateTime("2025-01-01 12:00:00.950000")),
        );
    }

    public function testSignatureMadeAfterTheGivenTimeIsNotVerified(): void
    {
        $key = self::key();
        $signedAt = new \DateTime("-1 hour");
        $this->assertFalse(
            self::verifyAt($key, $signedAt, new \DateTime("-2 hours")),
        );
        $this->assertTrue(self::verifyAt($key, $signedAt, $signedAt));
    }
}
