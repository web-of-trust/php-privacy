<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use DateTimeImmutable;
use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for "encrypt" of bin/php-privacy-sop with a CERTS input
 * that holds a bundle of certificates. Certificates in the bundle that
 * cannot encrypt (expired, revoked, signing only) are skipped; the input
 * fails with CERT_CANNOT_ENCRYPT (17) only if none of them can encrypt.
 */
class SopEncryptCertBundleTest extends OpenPGPTestCase
{
    private static string $dir;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/sop-bundle-test-' . bin2hex(random_bytes(6));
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

    private static function key(bool $signOnly = false, ?DateTimeImmutable $time = null, int $expiry = 0)
    {
        return OpenPGP::generateKey(
            ["Alice <alice@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
            keyExpiry: $expiry,
            signOnly: $signOnly,
            time: $time,
        )->decrypt("password");
    }

    /** The certificates as one binary bundle. */
    private static function bundle(array $certs): string
    {
        return implode(array_map(
            static fn ($cert) => $cert->getPacketList()->encode(),
            $certs,
        ));
    }

    private static function unusable(): array
    {
        $expired = self::key(time: new DateTimeImmutable('-2 days'), expiry: 86400);
        $revoking = self::key();
        return [
            'expired' => $expired->toPublic(),
            'revoked' => $revoking->toPublic()->revokeBy($revoking),
            'signing only' => self::key(signOnly: true)->toPublic(),
        ];
    }

    public function testBundleWithUnusableCertificateEncryptsToTheUsableOne()
    {
        [, $key] = self::sop(['generate-key', 'Bob <bob@example.org>']);
        [, $cert] = self::sop(['extract-cert'], $key);
        $usable = OpenPGP::readPublicKey($cert);
        $keyFile = self::file('usable.key', $key);
        foreach (self::unusable() as $case => $cert) {
            $certs = self::file('bundle.pgp', self::bundle([$cert, $usable]));
            [$code, $encrypted] = self::sop(['encrypt', $certs], 'Hello World :)');
            $this->assertSame(0, $code, "bundle with $case certificate");
            [$code, $plain] = self::sop(['decrypt', $keyFile], $encrypted);
            $this->assertSame(0, $code, "decrypt, bundle with $case certificate");
            $this->assertSame('Hello World :)', $plain);
        }
    }

    public function testBundleWithoutUsableCertificateFails()
    {
        $certs = self::file('unusable.pgp', self::bundle(array_values(self::unusable())));
        [$code] = self::sop(['encrypt', $certs], 'Hello World :)');
        $this->assertSame(17, $code);
    }

    public function testSingleUnusableCertificateFails()
    {
        foreach (self::unusable() as $case => $cert) {
            $certs = self::file('single.pgp', self::bundle([$cert]));
            [$code] = self::sop(['encrypt', $certs], 'Hello World :)');
            $this->assertSame(17, $code, "single $case certificate");
        }
    }
}
