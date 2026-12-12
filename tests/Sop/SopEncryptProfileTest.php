<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Message\EncryptedMessage;
use OpenPGP\Packet\{SymEncryptedIntegrityProtectedData, SymmetricKeyEncryptedSessionKey};
use PHPUnit\Framework\TestCase;

/**
 * bin/php-privacy-sop encrypt has the profiles rfc4880 (default) and rfc9580; with
 * rfc9580, data encrypted with a password gets SKESK v6 and SEIPD v2.
 */
class SopEncryptProfileTest extends TestCase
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

    private static function versions(string $armored): array
    {
        $skesk = $seipd = null;
        foreach (EncryptedMessage::fromArmored($armored)->getPacketList() as $packet) {
            if ($packet instanceof SymmetricKeyEncryptedSessionKey) {
                $skesk = $packet->getVersion();
            }
            if ($packet instanceof SymEncryptedIntegrityProtectedData) {
                $seipd = $packet->getVersion();
            }
        }
        return [$skesk, $seipd];
    }

    public function testListProfiles(): void
    {
        [$code, $stdout] = self::sop(['list-profiles', 'encrypt']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString("rfc4880: (default)", $stdout);
        $this->assertStringContainsString("rfc9580: ", $stdout);
    }

    public function testPasswordWithEachProfile(): void
    {
        $password = tempnam(sys_get_temp_dir(), 'sop');
        file_put_contents($password, 'password');
        try {
            foreach ([[[], [4, 1]], [['--profile=rfc4880'], [4, 1]], [['--profile=rfc9580'], [6, 2]]] as [$profile, $expected]) {
                [$code, $encrypted] = self::sop(['encrypt', ...$profile, '--with-password', $password], 'Hello, world!');
                $this->assertSame(0, $code);
                $this->assertSame($expected, self::versions($encrypted));
                [$code, $plaintext] = self::sop(['decrypt', '--with-password', $password], $encrypted);
                $this->assertSame(0, $code);
                $this->assertSame('Hello, world!', $plaintext);
            }
        } finally {
            unlink($password);
        }
    }

    public function testUnknownProfile(): void
    {
        [$code] = self::sop(['encrypt', '--profile=rfc9999', '--with-password', '/dev/null'], 'x');
        $this->assertSame(89, $code);
    }
}
