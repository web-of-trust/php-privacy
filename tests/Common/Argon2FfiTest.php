<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Common\{Argon2S2K, Config};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for Argon2 with libargon2 over FFI (Config::argon2Ffi()).
 * The expected values were computed with another Argon2id implementation
 * (argon2-cffi). Tests that need libargon2 are skipped where FFI or the
 * library is not available.
 */
class Argon2FfiTest extends OpenPGPTestCase
{
    protected function tearDown(): void
    {
        Config::setArgon2Ffi(false);
        Config::setArgon2FfiLibrary("libargon2.so.1");
        parent::tearDown();
    }

    private function requireLibargon2(): void
    {
        if (!class_exists(\FFI::class)) {
            $this->markTestSkipped("The FFI extension is not available.");
        }
        try {
            \FFI::cdef("", Config::getArgon2FfiLibrary());
        } catch (\Throwable) {
            $this->markTestSkipped("libargon2 is not available.");
        }
    }

    public function testOffByDefault()
    {
        $this->assertFalse(Config::argon2Ffi());
    }

    public static function knownAnswerProvider(): array
    {
        return [
            "salt with a zero octet" => [
                "aa621e7c9d4d4c554a009adfe6946d4c",
                "password",
                3,
                "fa3c1ad02dd25fe4168d276aed464916b0a12d285db429bd31a3537c31046bb3",
            ],
            "printable salt" => [
                bin2hex("abcdefgh12345678"),
                "pw",
                2,
                "374f3d847a968ed46fd7bcc356fec807d121d7063986cfa2bf17b13ecf4f5f28",
            ],
        ];
    }

    /**
     * @dataProvider knownAnswerProvider
     */
    public function testKnownAnswer(
        string $salt,
        string $passphrase,
        int $iteration,
        string $expected,
    ) {
        $this->requireLibargon2();
        Config::setArgon2Ffi(true);
        // Parallelism 4, memory 2^12 KiB.
        $s2k = new Argon2S2K(hex2bin($salt), $iteration, 4, 12);
        $this->assertSame($expected, bin2hex($s2k->produceKey($passphrase, 32)));
    }

    /**
     * Without the argon2 program in the PATH, the setting computes a
     * parallelism above 1, which libsodium cannot.
     */
    public function testWithoutProgramParallelismAboveOne()
    {
        $this->requireLibargon2();
        $path = getenv("PATH");
        putenv("PATH=/nonexistent");
        try {
            Config::setArgon2Ffi(true);
            $s2k = new Argon2S2K("abcdefgh12345678", 2, 4, 12);
            $this->assertSame(
                "374f3d847a968ed46fd7bcc356fec807d121d7063986cfa2bf17b13ecf4f5f28",
                bin2hex($s2k->produceKey("pw", 32)),
            );
        } finally {
            putenv("PATH=" . $path);
        }
    }

    /**
     * The same without the setting fails, so the PATH above has no argon2
     * program.
     */
    public function testWithoutProgramAndSettingOffParallelismAboveOneFails()
    {
        if (!function_exists("sodium_crypto_pwhash")) {
            $this->markTestSkipped("libsodium is not available.");
        }
        $path = getenv("PATH");
        putenv("PATH=/nonexistent");
        try {
            $this->expectException(\InvalidArgumentException::class);
            new Argon2S2K("abcdefgh12345678", 2, 4, 12);
        } finally {
            putenv("PATH=" . $path);
        }
    }

    public function testTurnedOnWithoutLibraryFails()
    {
        Config::setArgon2Ffi(true);
        Config::setArgon2FfiLibrary("/nonexistent/libargon2.so");
        $s2k = new Argon2S2K("abcdefgh12345678", 2, 4, 12);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessageMatches(
            class_exists(\FFI::class)
                ? "/libargon2 could not be loaded/"
                : "/FFI extension is not available/"
        );
        $s2k->produceKey("pw", 32);
    }
}
