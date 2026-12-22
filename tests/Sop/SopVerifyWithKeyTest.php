<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Common\Armor;
use OpenPGP\Enum\ArmorType;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for `verify --with-key` and `inline-verify --with-key` of
 * bin/php-privacy-sop: the signatures are checked against the public parts
 * of the keys given that way, as against CERTS. A key bundle may start with
 * a packet of a type PHP Privacy does not know; a non-critical one is
 * ignored (RFC 9580, section 4.3).
 */
class SopVerifyWithKeyTest extends OpenPGPTestCase
{
    private static string $dir;
    private static string $key;
    private static string $cert;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/sop-test-' . bin2hex(random_bytes(6));
        mkdir(self::$dir);
        [, self::$key] = self::sop(['generate-key', 'Alice <alice@example.org>']);
        [, self::$cert] = self::sop(['extract-cert'], self::$key);
    }

    public static function tearDownAfterClass(): void
    {
        foreach (glob(self::$dir . '/*') as $file) {
            unlink($file);
        }
        rmdir(self::$dir);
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

    private function assertExit(int $expected, array $args, string $stdin = ''): string
    {
        [$code, $stdout] = self::sop($args, $stdin);
        $this->assertSame($expected, $code, 'sop ' . implode(' ', $args));
        return $stdout;
    }

    public function testVerifyWithKey(): void
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        [, $other] = self::sop(['generate-key', 'Bob <bob@example.org>']);
        $other = self::file('other', $other);
        $signature = self::file('sig', $this->assertExit(0, ['sign', $key], 'data'));

        $withKey = $this->assertExit(0, ['verify', '--with-key', $key, $signature], 'data');
        $withCert = $this->assertExit(0, ['verify', $signature, $cert], 'data');
        $this->assertSame($withCert, $withKey);
        $this->assertExit(3, ['verify', '--with-key', $key, $signature], 'other data');
        $this->assertExit(3, ['verify', '--with-key', $other, $signature], 'data');
        // --with-key and CERTS together
        $this->assertExit(0, ['verify', '--with-key', $other, $signature, $cert], 'data');
        // a key given with --with-key is not unlocked
        $password = self::file('password', 'secret');
        $locked = self::file('locked', $this->assertExit(
            0, ['generate-key', '--with-key-password', $password, 'Carol <carol@example.org>']
        ));
        $lockedSignature = self::file('locked-sig', $this->assertExit(
            0, ['sign', '--with-key-password', $password, $locked], 'data'
        ));
        $this->assertExit(0, ['verify', '--with-key', $locked, $lockedSignature], 'data');
        $this->assertExit(
            0, ['verify', '--with-key', $locked, '--with-key-password', $password, $lockedSignature], 'data'
        );
        // neither CERTS nor --with-key
        $this->assertExit(19, ['verify', $signature], 'data');
    }

    public function testInlineVerifyWithKey(): void
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        $signed = $this->assertExit(0, ['inline-sign', '--as', 'clearsigned', $key], "data\n");
        $this->assertSame(
            $this->assertExit(0, ['inline-verify', $cert], $signed),
            $this->assertExit(0, ['inline-verify', '--with-key', $key], $signed),
        );
        $this->assertExit(3, ['inline-verify', '--with-key', $key], str_replace("\ndata\n", "\ndatA\n", $signed));
        $this->assertExit(19, ['inline-verify'], $signed);
    }

    public function testKeyBundleStartingWithANonCriticalPacket(): void
    {
        // packet type 40, the first non-critical type, with an arbitrary body
        $unknown = "\xe8\x08" . random_bytes(8);
        $bundle = self::file('bundle', Armor::encode(
            ArmorType::PrivateKey,
            $unknown . Armor::decode(self::$key)->getData(),
        ));
        $signature = self::file('sig', $this->assertExit(0, ['sign', self::file('key', self::$key)], 'data'));
        $this->assertExit(0, ['verify', '--with-key', $bundle, $signature], 'data');
    }
}
