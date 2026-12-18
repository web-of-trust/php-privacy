<?php declare(strict_types=1);

namespace OpenPGP\Tests\Examples;

use OpenPGP\Key\PrivateKey;
use OpenPGP\Packet\{PacketList, SecretKey, SecretSubkey};
use OpenPGP\Tests\OpenPGPTestCase;
use Symfony\Component\Process\Process;

require_once dirname(__DIR__, 2) . "/examples/chain/07-reject-broken.php";

/**
 * Runs the Alice and Bob chain in examples/chain.
 */
class ChainTest extends OpenPGPTestCase
{
    private const CHAIN = __DIR__ . "/../../examples/chain";

    public function testTheWholeChain(): void
    {
        $alice = generateKeyFor("Alice <alice@example.org>", "alice");
        $bob = generateKeyFor("Bob <bob@example.org>", "bob");
        $this->assertSame(6, $alice->getVersion());
        $this->assertSame(6, $bob->getVersion());
        $this->assertSame(
            $alice->getFingerprint(),
            unlockKey(exportSecretKey($alice), "alice")->getFingerprint(),
        );
        $this->assertSame(
            $bob->getFingerprint(),
            readReceivedKey(publicKeyOf($bob))->getFingerprint(),
        );

        $alicePublic = receivePublicKey(publicKeyOf($alice), $alice->getFingerprint(true));
        $bobPublic = receivePublicKey(publicKeyOf($bob), $bob->getFingerprint(true));
        $this->assertFalse($bobPublic->isPrivate());

        $message = encryptFor("Hello Bob", $bobPublic);
        $this->assertSame("Hello Bob", decryptWith($message, $bob));

        $signed = signAndEncrypt("Meet me at noon", $alice, $bobPublic);
        $this->assertSame(
            ["text" => "Meet me at noon", "verified" => true],
            decryptAndVerify($signed, $bob, $alicePublic),
        );
        $this->assertFalse(decryptAndVerify($signed, $bob, $bobPublic)["verified"]);

        $signature = signDetached("release 1.0", $alice);
        $this->assertTrue(verifyDetached("release 1.0", $signature, $alicePublic));
        $this->assertFalse(verifyDetached("release 1.1", $signature, $alicePublic));

        $bobRevoked = receivePublicKey(revoke($bob, "retired"), $bob->getFingerprint(true));
        $this->assertTrue($bobRevoked->isRevoked());
        $this->assertFalse($bobPublic->isRevoked());

        $this->assertSame(
            ["text" => "Hello Bob", "refused" => null],
            readSafely($message, $bob),
        );
        $this->assertSame(
            ["text" => null, "refused" => "Decryption failed."],
            readSafely(damage($message), $bob),
        );
    }

    /**
     * unlockKey() reads a key whose primary key holds no secret part, and
     * such a key still decrypts with its encryption subkey.
     */
    public function testUnlockKeyWithoutSecretPrimaryKey(): void
    {
        $bob = generateKeyFor("Bob <bob@example.org>", "bob");
        $packets = [];
        foreach ($bob->getPacketList() as $packet) {
            // The primary key goes public; the subkeys keep their secret.
            $packets[] = $packet instanceof SecretKey && !$packet instanceof SecretSubkey
                ? $packet->getPublicKey()
                : $packet;
        }
        $stripped = PrivateKey::fromBytes((new PacketList($packets))->encode());

        $unlocked = unlockKey($stripped->armor(), "bob");
        $this->assertSame($bob->getFingerprint(), $unlocked->getFingerprint());
        $this->assertSame("Hello Bob", decryptWith(encryptFor("Hello Bob", $bob->toPublic()), $unlocked));
    }

    public function testDescribeKey(): void
    {
        $alice = generateKeyFor("Alice <alice@example.org>", "alice");
        $rows = describeKey($alice->toPublic());
        $this->assertSame(["Fingerprint", $alice->getFingerprint(true)], $rows[0]);
        $this->assertContains(["Version", "6"], $rows);
        $this->assertContains(["Secret key", "no"], $rows);
        $this->assertContains(["User ID", "Alice <alice@example.org>"], $rows);
        $this->assertContains(["Secret key", "yes"], describeKey($alice));
        $this->assertCount(1, array_filter($rows, static fn (array $row): bool => str_starts_with($row[0], "Subkey ")));
    }

    public function testAnotherFingerprintIsRefused(): void
    {
        $alice = generateKeyFor("Alice <alice@example.org>", "alice");
        $bob = generateKeyFor("Bob <bob@example.org>", "bob");
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("The fingerprint does not match.");
        receivePublicKey(publicKeyOf($bob), $alice->getFingerprint(true));
    }

    public function testRevokedKeyIsNotEncryptedTo(): void
    {
        $bob = generateKeyFor("Bob <bob@example.org>", "bob");
        $bobRevoked = receivePublicKey(revoke($bob, "retired"), $bob->getFingerprint(true));
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("is revoked.");
        encryptFor("Hello Bob", $bobRevoked);
    }

    public static function scriptProvider(): array
    {
        $scripts = [];
        foreach (glob(self::CHAIN . "/*.php") as $script) {
            $scripts[basename($script)] = [basename($script)];
        }
        return $scripts;
    }

    /**
     * Every station runs on its own, and so does run.php.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider("scriptProvider")]
    public function testScriptRunsOnItsOwn(string $script): void
    {
        $process = new Process([PHP_BINARY, self::CHAIN . "/" . $script]);
        $process->run();
        $this->assertSame(0, $process->getExitCode(), $process->getErrorOutput());
        $this->assertSame("", $process->getErrorOutput());
        $this->assertNotSame("", $process->getOutput());
        $this->assertStringNotContainsString("could still", $process->getOutput());
    }

    /**
     * A station prints only when it is run itself, not when another
     * script loads its functions.
     */
    public function testLoadingTheChainPrintsNothing(): void
    {
        $process = new Process([
            PHP_BINARY,
            "-r",
            'require $argv[1];',
            self::CHAIN . "/07-reject-broken.php",
        ]);
        $process->run();
        $this->assertSame(0, $process->getExitCode(), $process->getErrorOutput());
        $this->assertSame("", $process->getOutput() . $process->getErrorOutput());
    }

    public function testThereAreSevenStations(): void
    {
        $stations = glob(self::CHAIN . "/0[1-7]-*.php");
        $this->assertCount(7, $stations);
    }
}
