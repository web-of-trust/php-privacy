<?php declare(strict_types=1);

namespace OpenPGP\Tests\Examples;

use OpenPGP\Enum\KeyType;
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;
use Symfony\Component\Process\Process;

require_once dirname(__DIR__, 2) . "/examples/key-generation.php";
require_once dirname(__DIR__, 2) . "/examples/key-reading.php";
require_once dirname(__DIR__, 2) . "/examples/cleartext-signing.php";
require_once dirname(__DIR__, 2) . "/examples/literal-data.php";
require_once dirname(__DIR__, 2) . "/examples/reading-messages-from-others.php";

/**
 * Runs the single examples in examples/.
 */
class ExamplesTest extends OpenPGPTestCase
{
    private const EXAMPLES = __DIR__ . "/../../examples";

    public function testKeyFunctions(): void
    {
        $passphrase = generatePassphrase();
        $privateKey = generateKeyOfType(["Alice <alice@example.org>"], $passphrase, KeyType::Curve25519);
        $decrypted = unlockKey($privateKey->armor(), $passphrase);
        $this->assertSame($privateKey->getFingerprint(), $decrypted->getFingerprint());
        $this->assertTrue($decrypted->isDecrypted());

        $publicKey = readReceivedKey($privateKey->toPublic()->armor());
        $this->assertFalse($publicKey->isPrivate());
        $other = generateKeyOfType(["Bob <bob@example.org>"], $passphrase, KeyType::Curve25519)->toPublic();
        $merged = mergeKeys([$publicKey, $other]);
        $this->assertSame(
            [$publicKey->getFingerprint(), $other->getFingerprint()],
            array_map(static fn ($key) => $key->getFingerprint(), $merged),
        );
    }

    public function testSigningFunctions(): void
    {
        $alice = generateKeyOfType(["Alice <alice@example.org>"], "alice", KeyType::Curve25519);
        $bob = generateKeyOfType(["Bob <bob@example.org>"], "bob", KeyType::Curve25519);

        $signed = signText("What we need", [$alice]);
        $this->assertTrue(verifyText($signed, [$alice->toPublic()])[0]->isVerified());
        $this->assertFalse(verifyText($signed, [$bob->toPublic()])[0]->isVerified());

        $signature = signTextDetached("What we need", [$alice]);
        $this->assertTrue(verifyTextDetached("What we need", $signature, [$alice->toPublic()])[0]->isVerified());
        $this->assertFalse(verifyTextDetached("What we need!", $signature, [$alice->toPublic()])[0]->isVerified());
    }

    public function testDataFunctions(): void
    {
        $alice = generateKeyOfType(["Alice <alice@example.org>"], "alice", KeyType::Curve25519);
        $bob = generateKeyOfType(["Bob <bob@example.org>"], "bob", KeyType::Curve25519);

        $armored = encryptData("some data", [$bob->toPublic()], ["a passphrase"], [$alice]);
        foreach ([decryptData($armored, [$bob]), decryptData($armored, passwords: ["a passphrase"])] as $message) {
            $this->assertSame("some data", $message->getLiteralData()->getData());
            $this->assertTrue(verifyData($message, [$alice->toPublic()])[0]->isVerified());
        }

        $this->expectException(\RuntimeException::class);
        decryptData($armored, [$alice]);
    }

    public function testReadMessage(): void
    {
        $armored = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            passwords: ["right"],
        )->armor();
        $this->assertSame("read 5 octets", readMessage($armored, "right"));
        $this->assertStringStartsWith("refused: ", readMessage($armored, "wrong"));
        $this->assertSame("refused: malformed message", readMessage("Hello", "right"));
    }

    public static function scriptProvider(): array
    {
        $scripts = [];
        foreach (glob(self::EXAMPLES . "/*.php") as $script) {
            $scripts[basename($script)] = [basename($script)];
        }
        return $scripts;
    }

    /**
     * Every example runs on its own.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider("scriptProvider")]
    public function testScriptRunsOnItsOwn(string $script): void
    {
        $process = new Process([PHP_BINARY, self::EXAMPLES . "/" . $script]);
        $process->setTimeout(120);
        $process->run();
        $this->assertSame(0, $process->getExitCode(), $process->getErrorOutput());
        $this->assertSame("", $process->getErrorOutput());
        $this->assertNotSame("", $process->getOutput());
        $fingerprints = ["key-decrypting.php" => 4, "key-reading.php" => 8];
        if (isset($fingerprints[$script])) {
            $this->assertSame(
                $fingerprints[$script],
                substr_count($process->getOutput(), "Key fingerprint: "),
            );
        }
    }

    /**
     * An example prints nothing and changes no settings when another
     * script loads its functions, and all of them load side by side.
     */
    public function testLoadingTheExamplesPrintsNothing(): void
    {
        $code = 'require $argv[1];'
            . ' $limits = static fn (): array => ['
            . ' \\OpenPGP\\Common\\Config::getMaxDecompressedSize(),'
            . ' \\OpenPGP\\Common\\Config::getMaxCompressionNesting(),'
            . ' \\OpenPGP\\Common\\Config::checkMessageGrammar(),'
            . ' ];'
            . ' $before = $limits();'
            . ' foreach (array_slice($argv, 2) as $script) { require_once $script; }'
            . ' echo $limits() === $before ? "" : "limits changed";';
        $process = new Process([
            PHP_BINARY,
            "-r",
            $code,
            dirname(__DIR__, 2) . "/vendor/autoload.php",
            ...glob(self::EXAMPLES . "/*.php"),
            self::EXAMPLES . "/chain/07-reject-broken.php",
        ]);
        $process->run();
        $this->assertSame(0, $process->getExitCode(), $process->getErrorOutput());
        $this->assertSame("", $process->getOutput() . $process->getErrorOutput());
    }

    public function testThereAreSixExamples(): void
    {
        $this->assertCount(6, glob(self::EXAMPLES . "/*.php"));
    }
}
