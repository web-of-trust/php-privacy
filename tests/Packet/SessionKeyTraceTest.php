<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\Packet\{PacketList, PublicKeyEncryptedSessionKey};
use OpenPGP\SessionKey\{KeyWrapper, SessionKey};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for key material in exception traces.
 *
 * When PHP keeps the arguments in exception traces
 * (zend.exception_ignore_args = 0, the default without a php.ini),
 * a failed session key decryption must not show the key encryption key.
 */
class SessionKeyTraceTest extends OpenPGPTestCase
{
    private $ignoreArgs;

    protected function setUp(): void
    {
        parent::setUp();
        $this->ignoreArgs = ini_set("zend.exception_ignore_args", "0");
    }

    protected function tearDown(): void
    {
        if ($this->ignoreArgs !== null && $this->ignoreArgs !== false) {
            ini_set("zend.exception_ignore_args", (string) $this->ignoreArgs);
        }
        parent::tearDown();
    }

    public static function keyProvider(): array
    {
        return [
            "ECDH P-256" => [KeyType::Ecc, EcAlgorithm::Secp256r1],
            "ECDH Curve25519" => [KeyType::Ecc, EcAlgorithm::Curve25519],
            "X25519" => [KeyType::Curve25519, EcAlgorithm::Secp521r1],
            "X448" => [KeyType::Curve448, EcAlgorithm::Secp521r1],
        ];
    }

    /**
     * @dataProvider keyProvider
     */
    public function testKeyEncryptionKeyIsNotInTrace(KeyType $type, EcAlgorithm $curve)
    {
        if (PHP_VERSION_ID < 80200) {
            $this->markTestSkipped("#[\SensitiveParameter] needs PHP 8.2.");
        }
        $privateKey = OpenPGP::generateKey(
            ["Trace <trace@example.com>"],
            "password",
            $type,
            curve: $curve,
        );
        $secretSubkey = $privateKey->getSubkeys()[0]->getKeyPacket();
        $pkesk = PublicKeyEncryptedSessionKey::encryptSessionKey(
            $secretSubkey->getPublicKey(),
            SessionKey::produceKey(),
        );
        $bytes = $pkesk->toBytes();
        $last = strlen($bytes) - 1;
        $bytes[$last] = chr(ord($bytes[$last]) ^ 1);

        try {
            PublicKeyEncryptedSessionKey::fromBytes($bytes)->decrypt(
                $secretSubkey,
            );
            $this->fail("A changed wrapped key was accepted.");
        } catch (\Throwable $e) {
            $frames = 0;
            for (; $e !== null; $e = $e->getPrevious()) {
                foreach ($e->getTrace() as $frame) {
                    if (
                        isset($frame["class"]) &&
                        is_a($frame["class"], KeyWrapper::class, true)
                    ) {
                        $frames++;
                        $this->assertInstanceOf(
                            \SensitiveParameterValue::class,
                            $frame["args"][0] ?? null,
                            "The key encryption key is in the trace of {$frame["function"]}().",
                        );
                    }
                }
            }
            $this->assertGreaterThan(0, $frames);
        }
    }

    public function testClearSecrets()
    {
        $first = random_bytes(32);
        $second = random_bytes(16);
        Helper::clearSecrets($first, $second);
        $this->assertSame("", $first);
        $this->assertSame("", $second);
    }
}
