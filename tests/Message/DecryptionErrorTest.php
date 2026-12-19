<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{LiteralData, PacketList};
use OpenPGP\Packet\PublicKeyEncryptedSessionKey as PKESK;
use OpenPGP\Packet\SymEncryptedIntegrityProtectedData as SEIPD;
use OpenPGP\Packet\Key\RSASessionKeyCryptor;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the error reported when decryption with a private
 * key fails (RFC 9580, section 13.5).
 */
class DecryptionErrorTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Config::presetRFC4880();
    }

    /**
     * Encrypt a session key block of our choosing to the RSA subkey and
     * return the error that decrypting the message reports.
     */
    private static function errorFor(
        PrivateKeyInterface $key,
        string $payload,
        string $seipd,
        bool $sessionKeyOnly = false,
    ): string {
        $subkey = $key->toPublic()->getEncryptionKeyPacket();
        $size = $subkey->getKeyMaterial()->getModulus()->getLengthInBytes();
        $pem = $subkey->getKeyMaterial()->getPublicKey()->toString("PKCS8");
        // PKCS#1 v1.5 type 2 block, padded by hand.
        $block =
            "\x00\x02" .
            str_repeat("\xAA", $size - 3 - strlen($payload)) .
            "\x00" .
            $payload;
        openssl_public_encrypt($block, $encrypted, $pem, OPENSSL_NO_PADDING);
        $pkesk = new PKESK(
            3,
            $subkey->getKeyID(),
            4,
            $subkey->getFingerprint(),
            KeyAlgorithm::RsaEncryptSign,
            RSASessionKeyCryptor::fromBytes(
                pack("n", strlen($encrypted) * 8) . $encrypted,
            ),
        );
        $bytes = (new PacketList([$pkesk]))->encode() . $seipd;
        try {
            if ($sessionKeyOnly) {
                OpenPGP::decryptSessionKey(
                    EncryptedMessage::fromBytes($bytes)->getPacketList(),
                    [$key],
                );
            } else {
                EncryptedMessage::fromBytes($bytes)->decrypt([$key]);
            }
            return "no error";
        } catch (\Throwable $e) {
            return get_class($e) . ": " . $e->getMessage();
        }
    }

    public function testFailuresCannotBeToldApart(): void
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
        )->decrypt("password");
        $seipd = SEIPD::encryptPackets(
            random_bytes(32),
            new PacketList([new LiteralData("hello")]),
        )->encode();
        $sessionKey = random_bytes(32);
        $checksum = pack("n", array_sum(unpack("C*", $sessionKey)) & 0xffff);

        $errors = [
            "unknown cipher" => self::errorFor(
                $key,
                "\x63" . $sessionKey . $checksum,
                $seipd,
            ),
            "bad checksum" => self::errorFor(
                $key,
                "\x09" . $sessionKey . "\x00\x00",
                $seipd,
            ),
            "short session key" => self::errorFor(
                $key,
                "\x09AAAAA" . pack("n", 5 * 65),
                $seipd,
            ),
            "integrity check" => self::errorFor(
                $key,
                "\x09" . $sessionKey . $checksum,
                $seipd,
            ),
        ];
        $this->assertSame(
            ["RuntimeException: Decryption failed."],
            array_values(array_unique($errors)),
        );
    }

    public function testSessionKeyFailuresCannotBeToldApart(): void
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
        )->decrypt("password");
        $seipd = SEIPD::encryptPackets(
            random_bytes(32),
            new PacketList([new LiteralData("hello")]),
        )->encode();
        $sessionKey = random_bytes(32);
        $checksum = pack("n", array_sum(unpack("C*", $sessionKey)) & 0xffff);

        $errors = [
            "unknown cipher" => self::errorFor(
                $key,
                "\x63" . $sessionKey . $checksum,
                $seipd,
                true,
            ),
            "bad checksum" => self::errorFor(
                $key,
                "\x09" . $sessionKey . "\x00\x00",
                $seipd,
                true,
            ),
            "short session key" => self::errorFor(
                $key,
                "\x09AAAAA" . pack("n", 5 * 65),
                $seipd,
                true,
            ),
            "wrong key length" => self::errorFor(
                $key,
                "\x07" . $sessionKey . $checksum,
                $seipd,
                true,
            ),
        ];
        $this->assertSame(
            ["RuntimeException: Session key decryption failed."],
            array_values(array_unique($errors)),
        );
        // A valid session key is still returned.
        $this->assertSame(
            "no error",
            self::errorFor(
                $key,
                "\x09" . $sessionKey . $checksum,
                $seipd,
                true,
            ),
        );
    }

    public function testRightKeyStillDecrypts(): void
    {
        $key = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            "password",
        )->decrypt("password");
        $bytes = OpenPGP::encrypt(OpenPGP::createLiteralMessage("hello"), [
            $key->toPublic(),
        ])->getPacketList()->encode();
        $this->assertSame(
            "hello",
            EncryptedMessage::fromBytes($bytes)
                ->decrypt([$key])
                ->getLiteralData()
                ->getData(),
        );
    }

    public function testPasswordErrorIsUnchanged(): void
    {
        // A fixed message: "hello", encrypted with the password "password".
        // With a wrong password the outcome depends on the salt of the
        // S2K specifier; for a freshly encrypted message it is
        // "Modification detected." or an unsupported algorithm in about
        // one case in twenty, which made this test fail at random.
        $armored = <<<EOT
-----BEGIN PGP MESSAGE-----

wy4ECQMIGBmdZMyzubDgyA1JV1u9yGXLxebuW/p+a9cm+XYdaz8I6liEtNBEYKzM0jYBb8uWBv7T
C/kSXWedAKxrwEuR5c4MuDJi53ZKDHLpFX2yfz3D2BHPKyTczvppjNCPww76dHE=
-----END PGP MESSAGE-----
EOT;
        $this->assertSame(
            "hello",
            OpenPGP::decryptMessage($armored, passwords: ["password"])
                ->getLiteralData()
                ->getData(),
        );
        try {
            OpenPGP::decryptMessage($armored, passwords: ["wrong"]);
            $this->fail("A wrong password decrypted the message.");
        } catch (\RuntimeException $e) {
            // The cause stays in the message after the first line.
            $lines = explode(PHP_EOL, $e->getMessage());
            $this->assertSame("Session key decryption failed.", $lines[0]);
            $this->assertNotEmpty($lines[1] ?? "");
        }
    }
}
