<?php declare(strict_types=1);

namespace OpenPGP\Tests\Common;

use OpenPGP\Enum\{EcAlgorithm, KeyAlgorithm, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Packet\Key\SessionKey;
use OpenPGP\Packet\{
    AeadEncryptedData,
    LiteralData,
    PacketList,
    SecretKey,
    SymEncryptedData,
    SymEncryptedIntegrityProtectedData,
};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for passphrases, passwords and secret key material in
 * exception traces.
 *
 * When PHP keeps the arguments in exception traces
 * (zend.exception_ignore_args = 0, the default without a php.ini), an
 * exception thrown while a key is read, decrypted or encrypted must not
 * show the passphrase or the secret key material in any frame.
 */
class SecretArgumentTraceTest extends OpenPGPTestCase
{
    const PASSPHRASE = "trace-passphrase-6c1d";

    private $ignoreArgs;

    protected function setUp(): void
    {
        parent::setUp();
        if (PHP_VERSION_ID < 80200) {
            $this->markTestSkipped("#[\SensitiveParameter] needs PHP 8.2.");
        }
        $this->ignoreArgs = ini_set("zend.exception_ignore_args", "0");
    }

    protected function tearDown(): void
    {
        if ($this->ignoreArgs !== null && $this->ignoreArgs !== false) {
            ini_set("zend.exception_ignore_args", (string) $this->ignoreArgs);
        }
        parent::tearDown();
    }

    /**
     * Run the call; it must throw. Return the frames whose arguments
     * contain the secret, and the number of hidden arguments.
     */
    private function trace(callable $fn, string $secret): array
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            $found = [];
            $hidden = 0;
            for (; $e !== null; $e = $e->getPrevious()) {
                foreach ($e->getTrace() as $frame) {
                    // The frames of this test hold the secret themselves.
                    $class = $frame["class"] ?? "";
                    if (
                        str_starts_with($class, "OpenPGP\\Tests\\") ||
                        str_contains($frame["function"], "{closure")
                    ) {
                        continue;
                    }
                    foreach ($frame["args"] ?? [] as $arg) {
                        foreach (is_array($arg) ? $arg : [$arg] as $value) {
                            if ($value instanceof \SensitiveParameterValue) {
                                $hidden++;
                            } elseif (
                                is_string($value) &&
                                str_contains($value, $secret)
                            ) {
                                $found[] = $class .
                                    ($frame["type"] ?? "") .
                                    $frame["function"];
                            }
                        }
                    }
                }
            }
            return [$found, $hidden];
        }
        $this->fail("No exception was thrown.");
    }

    private function assertNotInTrace(callable $fn, string $secret): void
    {
        [$found, $hidden] = $this->trace($fn, $secret);
        $this->assertSame([], $found);
        $this->assertGreaterThan(0, $hidden);
    }

    public static function keyProvider(): array
    {
        return [
            "v4" => [KeyType::EcAlgorithm],
            "v6" => [KeyType::Curve25519],
        ];
    }

    /**
     * @dataProvider keyProvider
     */
    public function testPassphraseIsNotInTrace(KeyType $type)
    {
        $armored = OpenPGP::generateKey(
            ["Trace <trace@example.com>"],
            self::PASSPHRASE,
            $type,
            curve: EcAlgorithm::Ed25519,
        )->armor();
        $wrong = "wrong-" . self::PASSPHRASE;
        $this->assertNotInTrace(
            fn() => OpenPGP::decryptPrivateKey($armored, $wrong),
            $wrong,
        );
        // The right passphrase, while a subkey passphrase is wrong.
        $this->assertNotInTrace(
            fn() => OpenPGP::readPrivateKey($armored)->decrypt(
                self::PASSPHRASE,
                ["wrong"],
            ),
            self::PASSPHRASE,
        );
    }

    public function testPasswordIsNotInTrace()
    {
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            passwords: [self::PASSPHRASE],
        )->armor();
        $wrong = "wrong-" . self::PASSPHRASE;
        $this->assertNotInTrace(
            fn() => OpenPGP::decryptMessage($message, passwords: [$wrong]),
            $wrong,
        );
    }

    public static function algorithmProvider(): array
    {
        return [
            "v4 EdDSA legacy" => [KeyAlgorithm::EdDsaLegacy],
            "v6 Ed25519" => [KeyAlgorithm::Ed25519],
        ];
    }

    /**
     * @dataProvider algorithmProvider
     */
    public function testSecretKeyMaterialIsNotInTrace(KeyAlgorithm $algorithm)
    {
        $secretKey = SecretKey::generate($algorithm);
        $bytes = $secretKey->toBytes();
        $material = substr($secretKey->getKeyMaterial()->toBytes(), -16);
        $this->assertStringContainsString($material, $bytes);

        // Shortened by one octet: the checksum or the key material fails.
        $this->assertNotInTrace(
            fn() => SecretKey::fromBytes(substr($bytes, 0, -1)),
            substr($material, 0, 8),
        );
        // A packet list with this key and a broken packet after it.
        $packet = chr(0xc5) . chr(0xff) . pack("N", strlen($bytes)) . $bytes;
        $this->assertNotInTrace(
            fn() => PacketList::decode($packet . chr(0xcd) . chr(200) . "x"),
            $material,
        );
    }

    public function testSessionKeyIsNotInTrace()
    {
        $bytes = SessionKey::produceKey()->toBytes();
        $last = strlen($bytes) - 1;
        $changed = $bytes;
        $changed[$last] = chr(ord($bytes[$last]) ^ 1);
        $this->assertNotInTrace(
            fn() => SessionKey::fromBytes($changed),
            substr($bytes, 1, 16),
        );
    }

    public function testPassphraseOfANewSubkeyIsNotInTrace()
    {
        // The primary key is still locked, so adding a subkey fails.
        $locked = OpenPGP::readPrivateKey(
            OpenPGP::generateKey(
                ["Trace <trace@example.com>"],
                self::PASSPHRASE,
                KeyType::EcAlgorithm,
                curve: EcAlgorithm::Ed25519,
            )->armor()
        );
        $this->assertNotInTrace(
            fn() => $locked->addSubkey(self::PASSPHRASE, KeyAlgorithm::EdDsaLegacy),
            self::PASSPHRASE,
        );
    }

    public function testSessionKeyOfChangedDataIsNotInTrace()
    {
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            passwords: [self::PASSPHRASE],
        );
        $sessionKey = OpenPGP::decryptSessionKey(
            $message->getPacketList(),
            passwords: [self::PASSPHRASE],
        )->getEncryptionKey();
        // The right password, but one octet of the encrypted data changed.
        $bytes = $message->getPacketList()->encode();
        $last = strlen($bytes) - 1;
        $bytes[$last] = chr(ord($bytes[$last]) ^ 1);
        $this->assertNotInTrace(
            fn() => OpenPGP::decryptMessage(
                $bytes,
                passwords: [self::PASSPHRASE],
                armored: false,
            ),
            $sessionKey,
        );
    }

    public function testKeyOfADataPacketIsNotInTrace()
    {
        // A key of the wrong length for the cipher.
        $key = str_repeat("k", 20);
        $packet = new SymEncryptedIntegrityProtectedData(
            1,
            "",
            packetList: new PacketList([new LiteralData("Hello")]),
        );
        $this->assertNotInTrace(fn() => $packet->encrypt($key), $key);
    }

    public static function dataPacketProvider(): array
    {
        return [
            "SEIPD" => [SymEncryptedIntegrityProtectedData::class],
            "AEAD encrypted data" => [AeadEncryptedData::class],
            "SED" => [SymEncryptedData::class],
        ];
    }

    /**
     * @dataProvider dataPacketProvider
     */
    public function testKeyOfEncryptPacketsIsNotInTrace(string $class)
    {
        // A key of the wrong length for the cipher.
        $key = str_repeat("k", 20);
        $this->assertNotInTrace(
            fn() => $class::encryptPackets(
                $key,
                new PacketList([new LiteralData("Hello")]),
            ),
            $key,
        );
    }

    public function testKeyOfADataPacketIsNotInTraceWhenDecrypting()
    {
        $encrypted = SymEncryptedIntegrityProtectedData::fromBytes(
            (new SymEncryptedIntegrityProtectedData(
                1,
                "",
                packetList: new PacketList([new LiteralData("Hello")]),
            ))->encrypt(str_repeat("g", 32))->toBytes()
        );
        // A key of the wrong length for the cipher.
        $key = str_repeat("k", 21);
        $this->assertNotInTrace(fn() => $encrypted->decrypt($key), $key);
    }
}
