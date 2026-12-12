<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Tests\OpenPGPTestCase;

/**
 * bin/php-privacy-sop is the command and the only entry under "bin" in
 * composer.json. bin/sop stays as a wrapper for direct calls.
 */
class SopWrapperTest extends OpenPGPTestCase
{
    private static function runSop(string $script, string ...$args): array
    {
        return self::runSopWithInput('', $script, ...$args);
    }

    private static function runSopWithInput(string $stdin, string $script, string ...$args): array
    {
        $command = [PHP_BINARY, __DIR__ . '/../../bin/' . $script, ...$args];
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return [proc_close($process), $stdout, $stderr];
    }

    public function testComposerListsOnlyTheNewCommand()
    {
        $composer = json_decode((string) file_get_contents(__DIR__ . '/../../composer.json'), true);
        $this->assertSame(['bin/php-privacy-sop'], $composer['bin']);
    }

    public function testWrapperGivesTheSameOutput()
    {
        foreach ([['version'], ['version', '--extended'], ['unknown-subcommand']] as $args) {
            $this->assertSame(self::runSop('php-privacy-sop', ...$args), self::runSop('sop', ...$args));
        }
    }

    public function testWrapperPassesStandardInput()
    {
        $armored = (string) file_get_contents(__DIR__ . '/../Data/EcCurve25519PublicKey.asc');
        [$code, $binary] = self::runSopWithInput($armored, 'sop', 'dearmor');
        $this->assertSame(0, $code);
        $this->assertNotSame('', $binary);
        $this->assertSame(self::runSopWithInput($armored, 'php-privacy-sop', 'dearmor'), [$code, $binary, '']);
        $this->assertSame(
            self::runSopWithInput($binary, 'php-privacy-sop', 'armor'),
            self::runSopWithInput($binary, 'sop', 'armor'),
        );
    }

    public function testMessagesNameTheCommand()
    {
        [$code, , $stderr] = self::runSop('sop', 'unknown-subcommand');
        $this->assertSame(69, $code);
        $this->assertStringStartsWith('php-privacy-sop: ', $stderr);
    }
}
