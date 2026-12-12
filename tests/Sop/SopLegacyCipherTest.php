<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use PHPUnit\Framework\TestCase;

/**
 * bin/php-privacy-sop decrypt warns on standard error when the data is encrypted with a
 * legacy cipher (RFC 9580, section 9.3). The messages were made with
 * GnuPG 2.4.4 (--symmetric --allow-old-cipher-algos, password "password").
 */
class SopLegacyCipherTest extends TestCase
{
    private const CAST5 = <<<EOT
-----BEGIN PGP MESSAGE-----

jA0EAwMK4b8A/T2GxjD/0jYBfDsPWv9ubVAd+HGPUtLeQthuNEUffqwl2mqy4Vy4
T6aXWDzGXcru8w6UyKCpMejzE8MQpv4=
=9Q9H
-----END PGP MESSAGE-----
EOT;

    private const TRIPLEDES = <<<EOT
-----BEGIN PGP MESSAGE-----

jA0EAgMKPSjH8Zg3hc//0jYBlx/xO7aH5idFj8KKQEqxgLjbWpsv7/MVyi7I3peV
y94l5GfQ/UixUVZHv+WBl0/HuLBlK2Q=
=bzXs
-----END PGP MESSAGE-----
EOT;

    private const AES128 = <<<EOT
-----BEGIN PGP MESSAGE-----

jA0EBwMKAfC2X/B1Y+L/0j4BynuckszdNk0TPnJtD+RNsi/1AFiaaQwIXdllRG/k
OdwRh3OQNLbtn0xBhNlTuS0sHphh4quN5X1bp0vTVg==
=Hcpo
-----END PGP MESSAGE-----
EOT;

    private static function decrypt(string $message): array
    {
        $password = tempnam(sys_get_temp_dir(), 'sop');
        file_put_contents($password, 'password');
        $command = [PHP_BINARY, __DIR__ . '/../../bin/php-privacy-sop', 'decrypt', '--with-password', $password];
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        fwrite($pipes[0], $message);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($process);
        unlink($password);
        return [$code, $stdout, $stderr];
    }

    public function testCast5GivesWarning(): void
    {
        [$code, $stdout, $stderr] = self::decrypt(self::CAST5);
        $this->assertSame(0, $code);
        $this->assertSame('Hello, world!', $stdout);
        $this->assertStringContainsString('CAST5', $stderr);
    }

    public function testTripleDesGivesWarning(): void
    {
        [$code, $stdout, $stderr] = self::decrypt(self::TRIPLEDES);
        $this->assertSame(0, $code);
        $this->assertSame('Hello, world!', $stdout);
        $this->assertStringContainsString('TripleDES', $stderr);
    }

    public function testAesGivesNoWarning(): void
    {
        [$code, $stdout, $stderr] = self::decrypt(self::AES128);
        $this->assertSame(0, $code);
        $this->assertSame('Hello, world!', $stdout);
        $this->assertSame('', $stderr);
    }
}
