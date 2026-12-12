<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Enum\KeyType;
use OpenPGP\Key\PrivateKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the exit codes of bin/php-privacy-sop on keys and certificates it
 * cannot use (section 8 of draft-dkg-openpgp-stateless-cli-16): an unknown
 * public key algorithm, a revoked or expired certificate, a key that
 * cannot sign.
 */
class SopFailureCodeTest extends OpenPGPTestCase
{
    private static string $dir;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/sop-test-' . bin2hex(random_bytes(6));
        mkdir(self::$dir);
    }

    public static function tearDownAfterClass(): void
    {
        foreach (glob(self::$dir . '/*') as $file) {
            unlink($file);
        }
        rmdir(self::$dir);
    }

    public function testCertificateWithUnknownPublicKeyAlgorithm()
    {
        $key = PrivateKey::generate(['Alice <alice@example.org>'], 'password', KeyType::Ecc);
        $bytes = $key->toPublic()->getPacketList()->encode();
        // New format packet header of two octets, then version, creation
        // time and the public key algorithm (RFC 9580, section 5.5.2).
        $this->assertSame(0xc6, ord($bytes[0]));
        $this->assertSame(4, ord($bytes[2]));
        $bytes[7] = chr(30);
        [$code, , $stderr] = self::sop(['encrypt', self::file('unknown-algo', $bytes)], 'data');
        $this->assertSame(13, $code, $stderr);

        // Other garbage still gives BAD_DATA.
        [$code] = self::sop(['encrypt', self::file('garbage', "\xc6\x01\x04")], 'data');
        $this->assertSame(41, $code);
    }

    public function testRevokedCertificateCannotEncrypt()
    {
        $key = PrivateKey::generate(['Bob <bob@example.org>'], 'password', KeyType::Ecc)->decrypt('password');
        [$code, , $stderr] = self::sop(['encrypt', self::file('revoked', $key->toPublic()->revokeBy($key)->armor())], 'data');
        $this->assertSame(17, $code);
        $this->assertStringContainsString('revoked', $stderr);
        [$code] = self::sop(['encrypt', self::file('not-revoked', $key->toPublic()->armor())], 'data');
        $this->assertSame(0, $code);
    }

    public function testExpiredCertificateCannotEncrypt()
    {
        $key = PrivateKey::generate(
            ['Carol <carol@example.org>'],
            'password',
            KeyType::Ecc,
            keyExpiry: 86400,
            time: new \DateTime('2020-01-01T00:00:00Z'),
        );
        [$code, , $stderr] = self::sop(['encrypt', self::file('expired', $key->toPublic()->armor())], 'data');
        $this->assertSame(17, $code);
        $this->assertStringContainsString('expired', $stderr);
    }

    public function testDsaKeyCannotSign()
    {
        $password = self::file('dsa-password', 'password');
        $key = __DIR__ . '/../Data/DsaPrivateKey.asc';
        [$code, , $stderr] = self::sop(['sign', '--with-key-password', $password, $key], 'data');
        $this->assertSame(79, $code);
        $this->assertStringContainsString('cannot sign', $stderr);
        [$code] = self::sop(['inline-sign', '--with-key-password', $password, $key], 'data');
        $this->assertSame(79, $code);
    }

    /**
     * Runs bin/php-privacy-sop and returns [exit code, stdout, stderr].
     */
    private static function sop(array $args, string $stdin = ''): array
    {
        $command = [PHP_BINARY, '-d', 'memory_limit=1G', __DIR__ . '/../../bin/php-privacy-sop', ...$args];
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return [proc_close($process), $stdout, $stderr];
    }

    private static function file(string $name, string $content): string
    {
        $path = self::$dir . '/' . $name;
        file_put_contents($path, $content);
        return $path;
    }
}
