<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Type\PrivateKeyInterface;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for signatures that no given key can check.
 */
class UnverifiableSignatureTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Config::presetRFC4880();
    }

    private static function key(string $userId): PrivateKeyInterface
    {
        return OpenPGP::generateKey(
            [$userId],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
    }

    public function testSignatureWithoutMatchingKeyIsReported(): void
    {
        $signer = self::key("Alice <alice@example.com>");
        $other = self::key("Bob <bob@example.com>");

        $verifications = OpenPGP::signCleartext("hello", [$signer])->verify([
            $other->toPublic(),
        ]);

        $this->assertCount(1, $verifications);
        $this->assertFalse($verifications[0]->isVerified());
        $this->assertSame(
            $signer->getSigningKeyPacket()->getKeyID(),
            $verifications[0]->getKeyID(),
        );
        $this->assertNotEmpty($verifications[0]->getVerificationError());
    }

    public function testEverySignatureHasAResult(): void
    {
        $alice = self::key("Alice <alice@example.com>");
        $bob = self::key("Bob <bob@example.com>");

        $verifications = OpenPGP::signCleartext("hello", [$alice, $bob])->verify(
            [$alice->toPublic()],
        );

        $this->assertCount(2, $verifications);
        $this->assertSame(
            [true, false],
            array_map(static fn($v) => $v->isVerified(), $verifications),
        );
    }

    public function testMatchingKeyStillVerifies(): void
    {
        $alice = self::key("Alice <alice@example.com>");

        $verifications = OpenPGP::signCleartext("hello", [$alice])->verify([
            $alice->toPublic(),
        ]);

        $this->assertCount(1, $verifications);
        $this->assertTrue($verifications[0]->isVerified());
    }
}
