<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Enum\{EcAlgorithm, KeyAlgorithm};
use OpenPGP\Key\PrivateKey;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, SecretKey, SecretSubkey};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for bin/php-privacy-sop with a KEYS input whose primary
 * key packet is public and whose subkeys are secret (RFC 9580, section
 * 10.2). Such a key block is read, and it signs with its signing subkey.
 */
class SopStrippedPrimaryKeyTest extends OpenPGPTestCase
{
    private static string $dir;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/sop-stripped-test-' . bin2hex(random_bytes(6));
        mkdir(self::$dir);
    }

    public static function tearDownAfterClass(): void
    {
        foreach (glob(self::$dir . '/*') as $file) {
            unlink($file);
        }
        rmdir(self::$dir);
    }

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

    public function testSignWithStrippedPrimaryKey()
    {
        [, $armored] = self::sop(['generate-key', 'Alice <alice@example.org>']);
        $key = PrivateKey::fromArmored($armored);
        // The signing subkey added here is protected with a password.
        $key = $key->addSubkey(
            'password',
            KeyAlgorithm::EdDsaLegacy,
            curve: EcAlgorithm::Ed25519,
            forSigning: true,
        );
        $packets = [];
        foreach ($key->getPacketList() as $packet) {
            $packets[] = $packet instanceof SecretKey && !$packet instanceof SecretSubkey
                ? $packet->getPublicKey()
                : $packet;
        }
        $stripped = (new PacketList($packets))->encode();
        $keyFile = self::file('stripped.key', $stripped);
        $certFile = self::file('cert.pgp', $key->toPublic()->armor());

        $password = self::file('password.txt', 'password');
        [$code, $signature, $stderr] = self::sop(
            ['sign', '--with-key-password=' . $password, $keyFile],
            'Hello World :)',
        );
        $this->assertSame(0, $code, $stderr);
        [$code] = self::sop(['verify', self::file('sig.asc', $signature), $certFile], 'Hello World :)');
        $this->assertSame(0, $code);
    }

    public function testPublicKeyBlockIsNotAKey()
    {
        [, $armored] = self::sop(['generate-key', 'Alice <alice@example.org>']);
        [, $cert] = self::sop(['extract-cert'], $armored);
        $public = OpenPGP::readPublicKey($cert)->getPacketList()->encode();
        [$code] = self::sop(['sign', self::file('public.key', $public)], 'Hello World :)');
        $this->assertNotSame(0, $code);
    }
}
