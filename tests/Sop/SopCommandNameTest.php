<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Tests\OpenPGPTestCase;

/**
 * bin/php-privacy-sop is the command and the only entry under "bin" in
 * composer.json. The old name bin/sop is gone.
 */
class SopCommandNameTest extends OpenPGPTestCase
{
    public function testComposerListsOnlyTheCommand()
    {
        $composer = json_decode((string) file_get_contents(__DIR__ . '/../../composer.json'), true);
        $this->assertSame(['bin/php-privacy-sop'], $composer['bin']);
    }

    public function testOldNameIsGone()
    {
        $this->assertFileDoesNotExist(__DIR__ . '/../../bin/sop');
        $this->assertFileExists(__DIR__ . '/../../bin/php-privacy-sop');
    }

    public function testMessagesNameTheCommand()
    {
        $command = [PHP_BINARY, __DIR__ . '/../../bin/php-privacy-sop', 'unknown-subcommand'];
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        fclose($pipes[0]);
        stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $this->assertSame(69, proc_close($process));
        $this->assertStringStartsWith('php-privacy-sop: ', $stderr);
    }
}
