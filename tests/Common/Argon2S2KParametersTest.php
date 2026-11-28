<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Common\{Argon2S2K, Config};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the parameters of the Argon2 string-to-key.
 */
class Argon2S2KParametersTest extends OpenPGPTestCase
{
    protected function tearDown(): void
    {
        if (method_exists(Config::class, "setMaxArgon2MemoryExponent")) {
            Config::setMaxArgon2MemoryExponent(21);
        }
    }

    private static function specifier(int $t, int $p, int $m): string
    {
        return "\x04" . str_repeat("s", 16) . chr($t) . chr($p) . chr($m);
    }

    public function testParametersOutsideTheRangeAreRejected(): void
    {
        $accepted = [];
        foreach (
            [
                "t=0" => [0, 1, 16],
                "p=0" => [1, 0, 16],
                "m=2" => [1, 1, 2],
                "m=32" => [1, 1, 32],
                "m=255" => [1, 1, 255],
                "p=4, m=4" => [1, 4, 4],
            ]
            as $name => [$t, $p, $m]
        ) {
            try {
                Argon2S2K::fromBytes(self::specifier($t, $p, $m));
                $accepted[] = $name;
            } catch (\InvalidArgumentException) {
            }
        }
        $this->assertSame([], $accepted);
    }

    public function testParametersAtTheLimitsAreAccepted(): void
    {
        foreach ([[1, 1, 3], [1, 1, 31], [255, 1, 16]] as [$t, $p, $m]) {
            $s2k = Argon2S2K::fromBytes(self::specifier($t, $p, $m));
            $this->assertSame(self::specifier($t, $p, $m), $s2k->toBytes());
        }
    }

    public function testMemoryExponentAboveTheLimitIsRefused(): void
    {
        $this->assertSame(21, Config::getMaxArgon2MemoryExponent());
        $s2k = Argon2S2K::fromBytes(self::specifier(1, 1, 22));
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(
            "Argon2 memory exponent 22 exceeds the limit of 21.",
        );
        $s2k->produceKey("password", 32);
    }

    public function testLowerLimitIsApplied(): void
    {
        Config::setMaxArgon2MemoryExponent(10);
        $this->assertSame(
            32,
            strlen(
                Argon2S2K::fromBytes(self::specifier(1, 1, 10))->produceKey(
                    "password",
                    32,
                ),
            ),
        );
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(
            "Argon2 memory exponent 11 exceeds the limit of 10.",
        );
        Argon2S2K::fromBytes(self::specifier(1, 1, 11))->produceKey(
            "password",
            32,
        );
    }

    public function testLimitOutsideTheRangeIsRejected(): void
    {
        $rejected = 0;
        foreach ([2, 32] as $limit) {
            try {
                Config::setMaxArgon2MemoryExponent($limit);
            } catch (\InvalidArgumentException) {
                $rejected++;
            }
        }
        $this->assertSame(2, $rejected);
    }
}
