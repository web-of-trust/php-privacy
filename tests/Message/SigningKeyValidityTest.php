<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\KeyType;
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for signing with a revoked or expired key.
 */
class SigningKeyValidityTest extends OpenPGPTestCase
{
    /**
     * A key made on 2020-01-01 that is valid for one day.
     */
    private static function expiredKey()
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.org>"],
            "password",
            KeyType::Ecc,
            keyExpiry: 86400,
            time: new \DateTime("2020-01-01T00:00:00Z")
        )->decrypt("password");
    }

    private static function revokedKey()
    {
        $key = OpenPGP::generateKey(
            ["Bob <bob@example.org>"],
            "password",
            KeyType::Ecc
        )->decrypt("password");
        return $key->revokeBy($key);
    }

    public function testSigningWithExpiredKeyIsRefused()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("is expired");
        OpenPGP::signDetached(
            OpenPGP::createLiteralMessage("Hello"),
            [self::expiredKey()]
        );
    }

    public function testSigningCleartextWithExpiredKeyIsRefused()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("is expired");
        OpenPGP::signCleartext("Hello", [self::expiredKey()]);
    }

    public function testSigningWithExpiredKeyBeforeExpiryIsVerified()
    {
        $key = self::expiredKey();
        $message = OpenPGP::createLiteralMessage("Hello");
        $verifications = OpenPGP::signDetached(
            $message,
            [$key],
            time: new \DateTime("2020-01-01T12:00:00Z")
        )->verify([$key->toPublic()], $message->getLiteralData());
        $this->assertNotEmpty($verifications);
        $this->assertTrue($verifications[0]->isVerified());
    }

    public function testSigningWithRevokedKeyIsRefused()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("is revoked");
        OpenPGP::sign(
            OpenPGP::createLiteralMessage("Hello"),
            [self::revokedKey()]
        );
    }

    public function testSigningCleartextWithRevokedKeyIsRefused()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("is revoked");
        OpenPGP::signDetachedCleartext("Hello", [self::revokedKey()]);
    }
}
