<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Common\Config;
use PHPUnit\Framework\TestCase;

/**
 * bin/php-privacy-sop turns on Argon2 over FFI when the FFI extension can load libargon2.
 * The message is protected with a password ("password") through an Argon2
 * S2K whose salt has a zero octet (aa621e7c9d4d4c554a009adfe6946d4c,
 * t=1, p=4, m=2^12); OpenPGP.js 6.2.2, PGPainless 2.0.5 and PGPy 0.6.0
 * decrypt it. Without FFI, the argon2 program cannot take that salt.
 */
class SopArgon2FfiTest extends TestCase
{
    private const MESSAGE = <<<EOT
-----BEGIN PGP MESSAGE-----
Version: PHP Privacy v2

w0gGJgcCFASqYh58nU1MVUoAmt/mlG1MAQQMIKLCZ0DJCWGgu8X08SS8LpLhfVkBJdJPXmmLyWM3
8iOh9CJSABTqUBmNFSF/d6PSWQIHAgyYaO89TYBZK1e0ISoTrSzM/Bye+o0Iy9KSdFvJkERFzR2L
MQ2rOqx9LqKcWhseO10T5P1gyWvERW4V6JfcFYYZnB4q36eWZ2My0aHsOGNH7s6NPWAM
-----END PGP MESSAGE-----
EOT;

    protected function setUp(): void
    {
        if (!class_exists(\FFI::class)) {
            $this->markTestSkipped("The FFI extension is not available.");
        }
        try {
            \FFI::cdef("", Config::getArgon2FfiLibrary());
        } catch (\Throwable) {
            $this->markTestSkipped("libargon2 cannot be loaded.");
        }
    }

    private static function sop(array $args, string $stdin = ""): array
    {
        $command = [PHP_BINARY, __DIR__ . "/../../bin/php-privacy-sop", ...$args];
        $process = proc_open($command, [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return [proc_close($process), $stdout, $stderr];
    }

    public function testExtendedVersionNamesIt(): void
    {
        [$code, $stdout] = self::sop(["version", "--extended"]);
        $this->assertSame(0, $code);
        $this->assertStringContainsString("Argon2 over FFI: yes", $stdout);
    }

    public function testSaltWithZeroOctetDecrypts(): void
    {
        $password = tempnam(sys_get_temp_dir(), "sop");
        file_put_contents($password, "password");
        try {
            [$code, $stdout] = self::sop(["decrypt", "--with-password", $password], self::MESSAGE);
        } finally {
            unlink($password);
        }
        $this->assertSame(0, $code);
        $this->assertSame("Hello, world!", $stdout);
    }
}
