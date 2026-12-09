<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Common\{Argon2S2K, Config};
use OpenPGP\Tests\OpenPGPTestCase;
use Symfony\Component\Process\ExecutableFinder;

/**
 * Testcase class for an Argon2 salt with a zero octet and the argon2
 * program, which takes the salt as a command line argument. The expected
 * value was computed with another Argon2id implementation (argon2-cffi).
 */
class Argon2SaltZeroOctetTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (empty((new ExecutableFinder())->find("argon2"))) {
            $this->markTestSkipped("The argon2 program is not available.");
        }
        Config::setArgon2Ffi(false);
    }

    public function testSaltWithZeroOctetGivesAClearException()
    {
        $s2k = new Argon2S2K(
            hex2bin("aa621e7c9d4d4c554a009adfe6946d4c"),
            3,
            4,
            12,
        );
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessageMatches("/zero octet.*setArgon2Ffi/");
        $s2k->produceKey("password", 32);
    }

    public function testSaltWithoutZeroOctetStillWorks()
    {
        $s2k = new Argon2S2K("abcdefgh12345678", 2, 4, 12);
        $this->assertSame(
            "374f3d847a968ed46fd7bcc356fec807d121d7063986cfa2bf17b13ecf4f5f28",
            bin2hex($s2k->produceKey("pw", 32)),
        );
    }
}
