<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Enum\{KeyAlgorithm, KeyType, RSAKeySize, SymmetricAlgorithm};
use OpenPGP\Key\PrivateKey;
use OpenPGP\Packet\{LiteralData, PacketList, SymEncryptedIntegrityProtectedData};
use OpenPGP\Packet\Key\SessionKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the exit codes of bin/php-privacy-sop
 * (section 8 of draft-dkg-openpgp-stateless-cli-16).
 */
class SopExitCodeTest extends OpenPGPTestCase
{
    private const SECP256K1_CERT = <<<'EOT'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mE8EaxXgdxMFK4EEAAoCAwRj8+SGZFCOBvXK+e740RJQqcRUhm007ceKo04ys2aH
Xnrim72KD09HgjIB7BIVwB9Jnm0ZGpgBA+JB0iDFdQvytBdUZXN0IDx0ZXN0QGV4
YW1wbGUub3JnPoiTBBMTCAA7FiEExviWAz4VqDRC1/620XR9Xz1KzgUFAmsV4HcC
GwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQ0XR9Xz1KzgXNzwD+IzCQ
q7aulOEqNxY1iaFR85fI3Xj8FhIt/5O20sNXgvgA/Rzxy4+dfM9wMdkJMMcuVwsF
G865XNkMi0vx09TyfEnu
=8FRQ
-----END PGP PUBLIC KEY BLOCK-----
EOT;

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

    public function testVersion()
    {
        $version = $this->assertExit(0, ['version']);
        $this->assertStringStartsWith('PHP Privacy', $version);
        $this->assertSame($version, $this->assertExit(0, ['version', '--backend']));
        $this->assertStringContainsString(
            'stateless-cli-16',
            $this->assertExit(0, ['version', '--sop-spec'])
        );
    }

    public function testUnsupportedSubcommandAndOption()
    {
        $this->assertExit(69, ['frobnicate']);
        $this->assertExit(37, ['version', '--frobnicate']);
    }

    public function testGenerateKey()
    {
        $this->assertExit(89, ['generate-key', '--profile', 'unknown', 'Bob <bob@example.org>']);
        $this->assertExit(0, ['list-profiles', 'generate-key']);
        $this->assertExit(89, ['list-profiles', 'sign']);
        $this->assertExit(0, ['generate-key', '--profile', 'rfc9580', 'Bob <bob@example.org>']);
    }

    public function testExtractCertFromGarbage()
    {
        $this->assertExit(41, ['extract-cert'], 'garbage');
    }

    public function testSignAndVerify()
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        $signature = self::file('sig', $this->assertExit(0, ['sign', $key], 'data'));
        $this->assertExit(0, ['verify', $signature, $cert], 'data');
        $this->assertExit(3, ['verify', $signature, $cert], 'other data');
        $this->assertExit(19, ['verify', $signature], 'data');
        $this->assertExit(19, ['sign'], 'data');
        $this->assertExit(61, ['sign', self::$dir . '/missing'], 'data');
        $this->assertExit(53, ['sign', '--as', 'text', $key], "\xff\xfe");
    }

    public function testLockedKey()
    {
        $password = self::file('password', 'secret');
        $locked = self::file('locked', $this->assertExit(
            0, ['generate-key', '--with-key-password', $password, 'Carol <carol@example.org>']
        ));
        $this->assertExit(67, ['sign', $locked], 'data');
        $this->assertExit(0, ['sign', '--with-key-password', $password, $locked], 'data');
    }

    public function testSeveralKeysInOneInput()
    {
        [, $other] = self::sop(['generate-key', 'Dave <dave@example.org>']);
        [, $otherCert] = self::sop(['extract-cert'], $other);
        $keys = self::file('keys', self::$key . $other);
        $signature = self::file('sigs', $this->assertExit(0, ['sign', $keys], 'data'));
        $verifications = $this->assertExit(
            0, ['verify', $signature, self::file('cert1', self::$cert), self::file('cert2', $otherCert)], 'data'
        );
        $this->assertCount(2, explode("\n", trim($verifications)));

        // The same two keys unarmored, one packet stream.
        [, $binary] = self::sop(['dearmor'], self::$key);
        [, $otherBinary] = self::sop(['dearmor'], $other);
        $keys = self::file('keys.bin', $binary . $otherBinary);
        $signature = self::file('sigs.bin', $this->assertExit(0, ['sign', $keys], 'data'));
        $verifications = $this->assertExit(
            0, ['verify', $signature, self::file('cert1', self::$cert), self::file('cert2', $otherCert)], 'data'
        );
        $this->assertCount(2, explode("\n", trim($verifications)));
    }

    public function testTextSignatureOverNormalizedLineEndings()
    {
        $key = self::file('key', self::$key);
        $signature = self::file('textsig', $this->assertExit(0, ['sign', '--as', 'text', $key], "a\r\nb\r\n"));
        $this->assertExit(0, ['verify', $signature, self::file('cert', self::$cert)], "a\nb\n");
    }

    public function testEncryptAndDecrypt()
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        $encrypted = $this->assertExit(0, ['encrypt', $cert], 'data');
        $this->assertSame('data', $this->assertExit(0, ['decrypt', $key], $encrypted));
        $this->assertExit(37, ['encrypt', '--session-key-out', self::$dir . '/sk-out', $cert], 'data');

        [, $wrong] = self::sop(['generate-key', 'Eve <eve@example.org>']);
        $this->assertExit(29, ['decrypt', self::file('wrong', $wrong)], $encrypted);

        $existing = self::file('existing', '');
        $this->assertExit(59, ['decrypt', '--session-key-out', $existing, $key], $encrypted);

        $sessionKey = self::$dir . '/session-key';
        $this->assertExit(0, ['decrypt', '--session-key-out', $sessionKey, $key], $encrypted);
        $this->assertSame('data', $this->assertExit(0, ['decrypt', '--with-session-key', $sessionKey], $encrypted));
    }

    public function testTextSignatureDoesNotIgnoreTrailingWhitespace()
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        $signature = self::file('textsig2', $this->assertExit(0, ['sign', '--as', 'text', $key], "one\ntwo\nthree"));
        $this->assertExit(0, ['verify', $signature, $cert], "one\r\ntwo\r\nthree");
        foreach (["one \ntwo\nthree", "one\t\ntwo\nthree", "one\ntwo\nthree "] as $changed) {
            $this->assertExit(3, ['verify', $signature, $cert], $changed);
        }

        // A text signature over data with trailing whitespace verifies over the same data.
        $data = "line one  \ntwo\t\nend\n";
        $signature = self::file('textsig3', $this->assertExit(0, ['sign', '--as', 'text', $key], $data));
        $this->assertExit(0, ['verify', $signature, $cert], $data);
    }

    public function testUserIdMustBeText()
    {
        $this->assertExit(53, ['generate-key', "\xff\xfe"]);
    }

    public function testPasswordWithTrailingWhitespace()
    {
        $withNewline = self::file('password-newline', "secret\n");
        $plain = self::file('password-plain', 'secret');
        $encrypted = $this->assertExit(0, ['encrypt', '--with-password', $withNewline], 'data');
        $this->assertSame('data', $this->assertExit(0, ['decrypt', '--with-password', $plain], $encrypted));
        $encrypted = $this->assertExit(0, ['encrypt', '--with-password', $plain], 'data');
        $this->assertSame('data', $this->assertExit(0, ['decrypt', '--with-password', $withNewline], $encrypted));
    }

    public function testEachPasswordIsTriedOnItsOwn()
    {
        // Encrypted with the password "secret". The password "wrong-8"
        // decrypts its session key packet to a key that only fails at the
        // encrypted data; the next password must still be tried.
        $encrypted = <<<EOT
-----BEGIN PGP MESSAGE-----

wy4ECQMIsxXrsQVfkh/gGjZ5X7ZKktOlqNL7+VLC6kGAimVoq8mdUHOivWJeqclI0jYBdkly8s4M
z9EzaGGVuDmYp6zvGeVHewY1F1bOplwbFcMg72fdyHf/pbKdyZ9d5Az5v2fYWPI=
-----END PGP MESSAGE-----
EOT;
        $wrong = self::file('password-wrong', 'wrong-8');
        $right = self::file('password-right', 'secret');
        $this->assertSame("data\n", $this->assertExit(
            0, ['decrypt', '--with-password', $wrong, '--with-password', $right], $encrypted
        ));
    }

    public function testIncompleteVerification()
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        $encrypted = $this->assertExit(0, ['encrypt', $cert], 'data');
        $this->assertExit(23, ['decrypt', '--verifications-out', self::$dir . '/verifications', $key], $encrypted);
        $this->assertExit(23, ['decrypt', '--verify-with', $cert, $key], $encrypted);
    }

    public function testSessionKeyDecryptionChecksTheMessage()
    {
        $sessionKey = SessionKey::produceKey(SymmetricAlgorithm::Aes128);
        $file = self::file('session-key', '7:' . strtoupper(bin2hex($sessionKey->getEncryptionKey())));
        $encrypt = static fn (array $packets): string => (new PacketList([
            SymEncryptedIntegrityProtectedData::encryptPacketsWithSessionKey($sessionKey, new PacketList($packets)),
        ]))->encode();

        $one = $encrypt([LiteralData::fromText('one')]);
        $this->assertSame('one', $this->assertExit(0, ['decrypt', '--with-session-key', $file], $one));

        // Two literal data packets are not one OpenPGP message.
        $two = $encrypt([LiteralData::fromText('one'), LiteralData::fromText('two')]);
        $this->assertExit(29, ['decrypt', '--with-session-key', $file], $two);
    }

    public function testWeakRsaKeyGivesWarning()
    {
        $rsa = PrivateKey::generate(['Rsa <rsa@example.org>'], 'rsa-password', KeyType::Rsa, RSAKeySize::Normal);
        $rsaKey = self::file('rsa-key', $rsa->armor());
        $rsaCert = self::file('rsa-cert', $rsa->toPublic()->armor());
        $password = self::file('rsa-password', 'rsa-password');

        [$code, $encrypted, $stderr] = self::sop(['encrypt', $rsaCert], 'data');
        $this->assertSame(0, $code);
        $this->assertStringContainsString('RSA', $stderr);

        [$code, $plaintext, $stderr] = self::sop(['decrypt', '--with-key-password', $password, $rsaKey], $encrypted);
        $this->assertSame(0, $code);
        $this->assertSame('data', $plaintext);
        $this->assertStringContainsString('RSA', $stderr);

        $signature = self::file('rsa-sig', $this->assertExit(0, ['sign', '--with-key-password', $password, $rsaKey], 'data'));
        [$code, , $stderr] = self::sop(['verify', $signature, $rsaCert], 'data');
        $this->assertSame(0, $code);
        $this->assertStringContainsString('RSA', $stderr);

        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        [$code, $encrypted, $stderr] = self::sop(['encrypt', $cert], 'data');
        $this->assertSame(0, $code);
        $this->assertSame('', $stderr);
        [$code, , $stderr] = self::sop(['decrypt', $key], $encrypted);
        $this->assertSame(0, $code);
        $this->assertSame('', $stderr);
        $signature = self::file('sig', $this->assertExit(0, ['sign', $key], 'data'));
        [$code, , $stderr] = self::sop(['verify', $signature, $cert], 'data');
        $this->assertSame(0, $code);
        $this->assertSame('', $stderr);
    }

    public function testWeakRsaSigningKeyGivesWarning()
    {
        $rsa = PrivateKey::generate(['Rsa <rsa@example.org>'], 'rsa-password', KeyType::Rsa, RSAKeySize::Normal);
        $rsaKey = self::file('rsa-sign-key', $rsa->armor());
        $password = self::file('rsa-sign-password', 'rsa-password');
        [$code, $signature, $stderr] = self::sop(['sign', '--with-key-password', $password, $rsaKey], 'data');
        $this->assertSame(0, $code);
        $this->assertStringContainsString(strtoupper($rsa->getKeyID(true)), $stderr);

        [$code, $signature, $stderr] = self::sop(['inline-sign', '--with-key-password', $password, $rsaKey], 'data');
        $this->assertSame(0, $code);
        $this->assertStringContainsString(strtoupper($rsa->getKeyID(true)), $stderr);

        [$code, , $stderr] = self::sop(['sign', self::file('key', self::$key)], 'data');
        $this->assertSame(0, $code);
        $this->assertSame('', $stderr);
    }

    public function testWeakRsaPrimaryKeyGivesWarning()
    {
        // A strong encryption subkey bound by a weak primary key.
        $rsa = PrivateKey::generate(['Rsa <rsa@example.org>'], 'rsa-password', KeyType::Rsa, RSAKeySize::Normal)
            ->addSubkey('rsa-password', KeyAlgorithm::RsaEncryptSign, RSAKeySize::High);
        $this->assertSame(3072, $rsa->toPublic()->getEncryptionKeyPacket()->getKeyStrength());
        $cert = self::file('rsa-primary-cert', $rsa->toPublic()->armor());
        [$code, , $stderr] = self::sop(['encrypt', $cert], 'data');
        $this->assertSame(0, $code);
        $this->assertStringContainsString(strtoupper($rsa->getKeyID(true)), $stderr);
    }

    public function testInlineSignAndVerify()
    {
        $key = self::file('key', self::$key);
        $cert = self::file('cert', self::$cert);
        $signed = $this->assertExit(0, ['inline-sign', '--as', 'clearsigned', $key], "data\n");
        $this->assertExit(0, ['inline-verify', $cert], $signed);
        $this->assertStringContainsString("\ndata\n", $signed);
        $this->assertExit(3, ['inline-verify', $cert], str_replace("\ndata\n", "\ndatA\n", $signed));
        $this->assertExit(83, ['inline-sign', '--as', 'clearsigned', '--no-armor', $key], "data\n");
    }

    public function testArmorAndDearmor()
    {
        $binary = $this->assertExit(0, ['dearmor'], self::$cert);
        $this->assertSame($binary, $this->assertExit(0, ['dearmor'], $this->assertExit(0, ['armor'], $binary)));
        $this->assertExit(41, ['armor'], 'not OpenPGP data');
        $this->assertExit(41, ['dearmor'], 'not OpenPGP data');

        // dearmor checks the packet headers and lengths only, so it also takes
        // a certificate this library cannot read (here: secp256k1).
        $secp256k1 = self::SECP256K1_CERT;
        $binary = $this->assertExit(0, ['dearmor'], $secp256k1);
        $this->assertSame(\base64_decode(implode('', array_slice(explode("\n", $secp256k1), 2, -2))), $binary);
        $this->assertExit(41, ['dearmor'], substr($binary, 0, -1));

        // armor reads the frame the same way and takes the kind of armor from the first packet.
        $armored = $this->assertExit(0, ['armor'], $binary);
        $this->assertStringStartsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----', $armored);
        $this->assertSame($binary, $this->assertExit(0, ['dearmor'], $armored));
        $this->assertExit(41, ['armor'], substr($binary, 0, -1));
        // Signature packets alone are a SIGNATURE; followed by another packet, a MESSAGE.
        $signature = $this->assertExit(0, ['sign', '--no-armor', self::file('key', self::$key)], 'data');
        $literal = (new PacketList([LiteralData::fromText('data')]))->encode();
        $this->assertStringStartsWith('-----BEGIN PGP SIGNATURE-----', $this->assertExit(0, ['armor'], $signature . $signature));
        $this->assertStringStartsWith('-----BEGIN PGP MESSAGE-----', $this->assertExit(0, ['armor'], $signature . $literal));
    }
}
