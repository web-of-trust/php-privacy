<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\OpenPGP;
use PHPUnit\Framework\TestCase;

/**
 * bin/php-privacy-sop generate-key without a user ID: with the profile
 * rfc9580 the key is a v6 key and needs none (RFC 9580, section 10.1.1);
 * with the default profile rfc4880 (v4 key) it stays unsupported.
 */
class SopGenerateKeyWithoutUserIdTest extends TestCase
{
    private static function sop(array $args, string $stdin = ''): array
    {
        $command = [PHP_BINARY, __DIR__ . '/../../bin/php-privacy-sop', ...$args];
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return [proc_close($process), $stdout, $stderr];
    }

    private static function file(string $content): string
    {
        $file = tempnam(sys_get_temp_dir(), 'sop');
        file_put_contents($file, $content);
        return $file;
    }

    public function testRfc9580WithoutUserIdRoundtrip(): void
    {
        [$code, $key] = self::sop(['generate-key', '--profile=rfc9580']);
        $this->assertSame(0, $code);
        $privateKey = OpenPGP::readPrivateKey($key);
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame([], $privateKey->getUsers());

        [$code, $cert] = self::sop(['extract-cert'], $key);
        $this->assertSame(0, $code);
        $keyFile = self::file($key);
        $certFile = self::file($cert);
        try {
            [$code, $encrypted] = self::sop(['encrypt', $certFile], 'Hello World :)');
            $this->assertSame(0, $code);
            [$code, $plaintext] = self::sop(['decrypt', $keyFile], $encrypted);
            $this->assertSame(0, $code);
            $this->assertSame('Hello World :)', $plaintext);

            [$code, $signature] = self::sop(['sign', $keyFile], 'Hello World :)');
            $this->assertSame(0, $code);
            $signatureFile = self::file($signature);
            try {
                [$code, $verifications] = self::sop(['verify', $signatureFile, $certFile], 'Hello World :)');
                $this->assertSame(0, $code);
                $this->assertNotSame('', trim($verifications));
            } finally {
                unlink($signatureFile);
            }
        } finally {
            unlink($keyFile);
            unlink($certFile);
        }
    }

    public function testRfc9580WithoutUserIdAndPassword(): void
    {
        $password = self::file('password');
        try {
            [$code, $key] = self::sop(['generate-key', '--profile=rfc9580', '--with-key-password', $password]);
            $this->assertSame(0, $code);
            $this->assertSame([], OpenPGP::readPrivateKey($key)->getUsers());
        } finally {
            unlink($password);
        }
    }

    public function testDefaultProfileWithoutUserIdStaysUnsupported(): void
    {
        foreach ([[], ['--profile=rfc4880']] as $profile) {
            [$code, $stdout] = self::sop(['generate-key', ...$profile]);
            $this->assertSame(37, $code);
            $this->assertSame('', $stdout);
        }
    }

    public function testRfc9580WithUserIdIsUnchanged(): void
    {
        [$code, $key] = self::sop(['generate-key', '--profile=rfc9580', 'Alice <alice@example.com>']);
        $this->assertSame(0, $code);
        $this->assertCount(1, OpenPGP::readPrivateKey($key)->getUsers());
    }
}
