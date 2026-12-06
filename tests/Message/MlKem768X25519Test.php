<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{EncryptionKeySelection, KeyAlgorithm, SymmetricAlgorithm};
use OpenPGP\Message\LiteralMessage;
use OpenPGP\Packet\{PublicKey, PublicKeyEncryptedSessionKey, PublicSubkey};
use OpenPGP\Packet\Key\SessionKey;
use OpenPGP\Packet\Key\{
    MlKem768X25519PublicKeyMaterial,
    MlKem768X25519SecretKeyMaterial,
    MlKem768X25519SessionKeyCryptor,
};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for ML-KEM-768+X25519 (RFC 9980).
 *
 * The keys and messages are the test vectors of RFC 9980, appendix A.2
 * (v4 key, PKESK v3 with SEIPD v1 and v2) and appendix A.3 (v6 key).
 * MlKem768X25519V4PrivateKeyWithEcdhSubkey is the v4 key of appendix A.2
 * with a newer Curve25519 ECDH subkey added by Sequoia (sq key subkey add).
 * MlKem768X25519V4MessageAll is encrypted to both subkeys of that key
 * (EncryptionKeySelection::All).
 */
class MlKem768X25519Test extends OpenPGPTestCase
{
    const V4_SUBKEY_FINGERPRINT = "e51dbfea51936988b5428fffa4f95f985ed61a51";
    const V6_SUBKEY_FINGERPRINT = "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d";
    const LITERAL_DATA = "Testing\n";

    private static function data(string $name): string
    {
        return file_get_contents("tests/Data/MlKem768X25519{$name}.asc");
    }

    protected function tearDown(): void
    {
        Config::setEncryptionKeySelection(EncryptionKeySelection::Newest);
        parent::tearDown();
    }

    /**
     * Encrypt to the key and return the algorithms of the PKESK packets.
     *
     * @return array<int>
     */
    private static function pkeskAlgorithms(
        string $name,
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
    ): array {
        $privateKey = OpenPGP::readPrivateKey(self::data($name));
        $encrypted = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::LITERAL_DATA),
            [$privateKey->toPublic()],
            symmetric: $symmetric,
        );
        $decrypted = OpenPGP::decryptMessage($encrypted->armor(), [$privateKey]);
        if ($decrypted->getLiteralData()->getData() !== self::LITERAL_DATA) {
            throw new \UnexpectedValueException("Round trip failed.");
        }
        $algorithms = array_map(
            static fn($pkesk) => $pkesk->getKeyAlgorithm()->value,
            iterator_to_array(
                $encrypted->getPacketList()
                    ->whereType(PublicKeyEncryptedSessionKey::class),
                false,
            ),
        );
        sort($algorithms);
        return $algorithms;
    }

    private function requireSupport(): void
    {
        if (!MlKem768X25519SessionKeyCryptor::isSupported()) {
            $this->markTestSkipped("ext/sodium has no ML-KEM-768 functions.");
        }
    }

    public function testReadV4Key(): void
    {
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $subkey = $privateKey->getSubkeys()[0];
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());
        $this->assertSame(4, $subkey->getVersion());
        $this->assertSame(self::V4_SUBKEY_FINGERPRINT, $subkey->getFingerprint(true));

        $material = $subkey->getKeyPacket()->getKeyMaterial();
        $this->assertInstanceOf(MlKem768X25519SecretKeyMaterial::class, $material);
        $this->assertSame(96, strlen($material->toBytes()));
        $this->assertInstanceOf(
            MlKem768X25519PublicKeyMaterial::class,
            $material->getPublicMaterial(),
        );
        $this->assertSame(1216, strlen($material->getPublicMaterial()->toBytes()));
        $this->assertSame(
            MlKem768X25519SessionKeyCryptor::isSupported(),
            $subkey->isEncryptionKey(),
        );

        $publicKey = OpenPGP::readPublicKey($privateKey->toPublic()->armor());
        $this->assertSame(
            self::V4_SUBKEY_FINGERPRINT,
            $publicKey->getSubkeys()[0]->getFingerprint(true),
        );
    }

    public function testReadV6Key(): void
    {
        $privateKey = OpenPGP::readPrivateKey(self::data("V6PrivateKey"));
        $subkey = $privateKey->getSubkeys()[0];
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(self::V6_SUBKEY_FINGERPRINT, $subkey->getFingerprint(true));
    }

    public function testDecryptV4SeipdV1Message(): void
    {
        $this->requireSupport();
        $message = OpenPGP::decryptMessage(
            self::data("V4MessageSeipdV1"),
            [OpenPGP::readPrivateKey(self::data("V4PrivateKey"))],
        );
        $this->assertSame(self::LITERAL_DATA, $message->getLiteralData()->getData());
    }

    public function testDecryptV4SeipdV2Message(): void
    {
        $this->requireSupport();
        $message = OpenPGP::decryptMessage(
            self::data("V4MessageSeipdV2"),
            [OpenPGP::readPrivateKey(self::data("V4PrivateKey"))],
        );
        $this->assertSame(self::LITERAL_DATA, $message->getLiteralData()->getData());
    }

    public function testDecryptV6Message(): void
    {
        $this->requireSupport();
        $message = OpenPGP::decryptMessage(
            self::data("V6Message"),
            [OpenPGP::readPrivateKey(self::data("V6PrivateKey"))],
        );
        $this->assertSame(self::LITERAL_DATA, $message->getLiteralData()->getData());
    }

    public function testEncryptDecrypt(): void
    {
        $this->requireSupport();
        foreach (["V4PrivateKey", "V6PrivateKey"] as $name) {
            $privateKey = OpenPGP::readPrivateKey(self::data($name));
            $literalData = $this->faker->sentence(10);
            $encrypted = OpenPGP::encrypt(
                OpenPGP::createLiteralMessage($literalData),
                [$privateKey->toPublic()],
            );
            $pkesk = $encrypted->getPacketList()
                ->whereType(PublicKeyEncryptedSessionKey::class)[0];
            $this->assertSame(KeyAlgorithm::MlKem768X25519, $pkesk->getKeyAlgorithm());

            $decrypted = OpenPGP::decryptMessage($encrypted->armor(), [$privateKey]);
            $this->assertSame($literalData, $decrypted->getLiteralData()->getData());
        }
    }

    public function testTamperedCipherTextIsRejected(): void
    {
        $this->requireSupport();
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $keyPacket = $privateKey->getSubkeys()[0]->getKeyPacket();
        $sessionKey = random_bytes(32);
        $cryptor = MlKem768X25519SessionKeyCryptor::encryptSessionKey(
            $sessionKey,
            $keyPacket->getKeyMaterial()->getPublicMaterial(),
            SymmetricAlgorithm::Aes256,
        );
        $bytes = $cryptor->toBytes();
        $this->assertSame(
            $sessionKey,
            MlKem768X25519SessionKeyCryptor::fromBytes($bytes, true)
                ->decryptSessionKey($keyPacket),
        );

        // one bit in the X25519 ciphertext, one in the ML-KEM-768 ciphertext
        foreach ([0, 32 + 500] as $offset) {
            $tampered = $bytes;
            $tampered[$offset] = chr(ord($tampered[$offset]) ^ 1);
            try {
                MlKem768X25519SessionKeyCryptor::fromBytes($tampered, true)
                    ->decryptSessionKey($keyPacket);
                $this->fail("Tampered ciphertext at {$offset} was accepted.");
            } catch (\UnexpectedValueException | \RuntimeException $e) {
                $this->assertNotSame("", $e->getMessage());
            }
        }
    }

    public function testSessionKeyLengthMustMatchSymmetric(): void
    {
        $this->requireSupport();
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $keyPacket = $privateKey->getSubkeys()[0]->getKeyPacket();
        $cryptor = MlKem768X25519SessionKeyCryptor::encryptSessionKey(
            random_bytes(32),
            $keyPacket->getKeyMaterial()->getPublicMaterial(),
            SymmetricAlgorithm::Aes256,
        );
        // the symmetric algorithm octet says AES-128, the key has 32 octets
        $bytes = $cryptor->toBytes();
        $offset = 32 + MlKem768X25519SessionKeyCryptor::MLKEM_CIPHERTEXT_SIZE + 1;
        $bytes[$offset] = chr(SymmetricAlgorithm::Aes128->value);
        $this->expectException(\LengthException::class);
        MlKem768X25519SessionKeyCryptor::fromBytes($bytes, true)
            ->decryptSessionKey($keyPacket);
    }

    public function testUnsupportedSubkeyIsSkipped(): void
    {
        if (MlKem768X25519SessionKeyCryptor::isSupported()) {
            $this->markTestSkipped("ext/sodium has ML-KEM-768 functions.");
        }
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $this->assertFalse($privateKey->getSubkeys()[0]->isEncryptionKey());
        $this->expectException(\RuntimeException::class);
        OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::LITERAL_DATA),
            [$privateKey->toPublic()],
        );
    }

    public function testSelectionNewest(): void
    {
        // Default: the newest encryption subkey, here the ECDH one.
        $this->assertSame(
            EncryptionKeySelection::Newest,
            Config::getEncryptionKeySelection(),
        );
        $this->assertSame(
            [KeyAlgorithm::Ecdh->value],
            self::pkeskAlgorithms("V4PrivateKeyWithEcdhSubkey"),
        );
    }

    public function testSelectionAll(): void
    {
        Config::setEncryptionKeySelection(EncryptionKeySelection::All);
        $this->assertSame(
            MlKem768X25519SessionKeyCryptor::isSupported()
                ? [KeyAlgorithm::Ecdh->value, KeyAlgorithm::MlKem768X25519->value]
                : [KeyAlgorithm::Ecdh->value],
            self::pkeskAlgorithms("V4PrivateKeyWithEcdhSubkey"),
        );
    }

    public function testSelectionPostQuantum(): void
    {
        $this->requireSupport();
        Config::setEncryptionKeySelection(EncryptionKeySelection::PostQuantum);
        $this->assertSame(
            [KeyAlgorithm::MlKem768X25519->value],
            self::pkeskAlgorithms("V4PrivateKeyWithEcdhSubkey"),
        );
        $this->assertSame(
            [KeyAlgorithm::MlKem768X25519->value],
            self::pkeskAlgorithms("V6PrivateKey"),
        );
    }

    public function testSelectionPostQuantumUsesAes256(): void
    {
        $this->requireSupport();
        Config::setEncryptionKeySelection(EncryptionKeySelection::PostQuantum);
        $this->assertSame(
            SymmetricAlgorithm::Aes256,
            LiteralMessage::generateSessionKey([], SymmetricAlgorithm::Aes128)
                ->getSymmetric(),
        );
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $this->expectException(\InvalidArgumentException::class);
        LiteralMessage::encryptSessionKey(
            SessionKey::produceKey(SymmetricAlgorithm::Aes128),
            [$privateKey->toPublic()],
        );
    }

    public function testSelectionPostQuantumFailsWithoutPostQuantumKey(): void
    {
        Config::setEncryptionKeySelection(EncryptionKeySelection::PostQuantum);
        $key = OpenPGP::generateKey(
            ["Traditional <traditional@example.com>"],
            "password",
            \OpenPGP\Enum\KeyType::Curve25519,
        );
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("post-quantum");
        OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::LITERAL_DATA),
            [$key->toPublic()],
        );
    }

    public function testV4PrimaryKeyIsRejected(): void
    {
        // RFC 9980, section 3.5: in v4 keys only as an encryption subkey.
        $publicKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"))
            ->toPublic();
        $body = $publicKey->getSubkeys()[0]->getKeyPacket()->toBytes();
        $this->assertSame(
            self::V4_SUBKEY_FINGERPRINT,
            bin2hex(PublicSubkey::fromBytes($body)->getFingerprint()),
        );
        $this->expectException(\InvalidArgumentException::class);
        PublicKey::fromBytes($body);
    }

    /**
     * Run the callable and fail on any PHP warning or notice it raises.
     */
    private function withoutWarnings(callable $callable): mixed
    {
        set_error_handler(static function (int $errno, string $errstr): bool {
            throw new \ErrorException($errstr, 0, $errno);
        });
        try {
            return $callable();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * All string arguments in the traces of the exception and of its
     * previous exceptions.
     *
     * @return array<string>
     */
    private static function traceStrings(\Throwable $e): array
    {
        $strings = [];
        $collect = static function ($value) use (&$collect, &$strings): void {
            if (is_string($value)) {
                $strings[] = $value;
            } elseif (is_array($value)) {
                array_walk($value, $collect);
            }
        };
        for (; $e !== null; $e = $e->getPrevious()) {
            foreach ($e->getTrace() as $frame) {
                $collect($frame["args"] ?? []);
            }
        }
        return $strings;
    }

    public function testTruncatedEncryptedSessionKeyIsRejected(): void
    {
        $prefix = str_repeat("\x01", 32 + MlKem768X25519SessionKeyCryptor::MLKEM_CIPHERTEXT_SIZE);
        $wrappedKey = str_repeat("\x02", 40);
        $cases = [
            "ciphertexts cut" => [substr($prefix, 0, 100), false],
            "no size octet" => [$prefix, false],
            "wrapped key cut" => [$prefix . chr(40) . substr($wrappedKey, 0, 39), false],
            "v3, size 0" => [$prefix . chr(0), true],
            "v3, size 1, no symmetric octet" => [$prefix . chr(1), true],
            "v3, size 41, no symmetric octet" => [$prefix . chr(41), true],
            "v3, wrapped key cut" => [
                $prefix . chr(41) . chr(SymmetricAlgorithm::Aes256->value) . substr($wrappedKey, 0, 39),
                true,
            ],
        ];
        foreach ($cases as $name => [$bytes, $v3]) {
            try {
                $this->withoutWarnings(
                    static fn() => MlKem768X25519SessionKeyCryptor::fromBytes($bytes, $v3),
                );
                $this->fail("Truncated encrypted session key was accepted: {$name}.");
            } catch (\LengthException $e) {
                $this->assertStringContainsString("ML-KEM-768+X25519", $e->getMessage(), $name);
            }
        }

        // the complete fields are read
        $cryptor = MlKem768X25519SessionKeyCryptor::fromBytes(
            $prefix . chr(41) . chr(SymmetricAlgorithm::Aes256->value) . $wrappedKey,
            true,
        );
        $this->assertSame($wrappedKey, $cryptor->getWrappedKey());
        $this->assertSame(SymmetricAlgorithm::Aes256, $cryptor->getSymmetric());
    }

    public function testTruncatedSecretKeyMaterialIsRejected(): void
    {
        $previous = ini_set("zend.exception_ignore_args", "0");
        try {
            $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
            $material = $privateKey->getSubkeys()[0]->getKeyPacket()->getKeyMaterial();
            $bytes = $material->toBytes();
            $this->assertSame(32 + 64, strlen($bytes));
            foreach ([strlen($bytes) - 1, 32 + 32, 31] as $length) {
                $truncated = substr($bytes, 0, $length);
                try {
                    MlKem768X25519SecretKeyMaterial::fromBytes(
                        $truncated,
                        $material->getPublicMaterial(),
                    );
                    $this->fail("Secret key material of {$length} octets was accepted.");
                } catch (\LengthException $e) {
                    if (PHP_VERSION_ID < 80200) {
                        // #[\SensitiveParameter] needs PHP 8.2
                        continue;
                    }
                    foreach (self::traceStrings($e) as $string) {
                        $this->assertFalse(
                            str_contains($string, substr($truncated, 0, 16)),
                            "Secret key material is in the exception trace.",
                        );
                    }
                }
            }
        } finally {
            ini_set("zend.exception_ignore_args", (string) $previous);
        }
    }

    public function testKeyEncryptionKeyIsNotInExceptionTrace(): void
    {
        $this->requireSupport();
        $previous = ini_set("zend.exception_ignore_args", "0");
        try {
            $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
            $keyPacket = $privateKey->getSubkeys()[0]->getKeyPacket();
            $cryptor = MlKem768X25519SessionKeyCryptor::encryptSessionKey(
                random_bytes(32),
                $keyPacket->getKeyMaterial()->getPublicMaterial(),
            );
            $bytes = $cryptor->toBytes();
            $bytes[strlen($bytes) - 1] = chr(ord($bytes[strlen($bytes) - 1]) ^ 1);
            try {
                MlKem768X25519SessionKeyCryptor::fromBytes($bytes)
                    ->decryptSessionKey($keyPacket);
                $this->fail("Tampered wrapped key was accepted.");
            } catch (\RuntimeException $e) {
                $this->assertNull($e->getPrevious());
                foreach ($e->getTrace() as $frame) {
                    $this->assertStringNotContainsString(
                        "KeyWrapper",
                        $frame["class"] ?? "",
                    );
                }
                foreach (self::traceStrings($e) as $string) {
                    $this->assertNotSame(
                        32,
                        strlen($string),
                        "A 32 octets string is in the exception trace.",
                    );
                }
            }
        } finally {
            ini_set("zend.exception_ignore_args", (string) $previous);
        }
    }

    public function testAllMessageIsReadWithOrWithoutMlKem(): void
    {
        // Encrypted to the ECDH subkey and to the ML-KEM-768+X25519 subkey.
        // Without the ML-KEM-768 functions it is read through the ECDH subkey.
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKeyWithEcdhSubkey"));
        $armored = self::data("V4MessageAll");
        $algorithms = array_map(
            static fn($pkesk) => $pkesk->getKeyAlgorithm()->value,
            iterator_to_array(
                OpenPGP::readEncryptedMessage($armored)->getPacketList()
                    ->whereType(PublicKeyEncryptedSessionKey::class),
                false,
            ),
        );
        sort($algorithms);
        $this->assertSame(
            [KeyAlgorithm::Ecdh->value, KeyAlgorithm::MlKem768X25519->value],
            $algorithms,
        );
        $decrypted = $this->withoutWarnings(
            static fn() => OpenPGP::decryptMessage($armored, [$privateKey]),
        );
        $this->assertSame(self::LITERAL_DATA, $decrypted->getLiteralData()->getData());
    }

    public function testSelectionPostQuantumToSeveralRecipients(): void
    {
        $this->requireSupport();
        Config::setEncryptionKeySelection(EncryptionKeySelection::PostQuantum);
        $v4 = OpenPGP::readPrivateKey(self::data("V4PrivateKeyWithEcdhSubkey"));
        $v6 = OpenPGP::readPrivateKey(self::data("V6PrivateKey"));
        $encrypted = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::LITERAL_DATA),
            [$v4->toPublic(), $v6->toPublic()],
        );
        $this->assertSame(
            [KeyAlgorithm::MlKem768X25519, KeyAlgorithm::MlKem768X25519],
            array_map(
                static fn($pkesk) => $pkesk->getKeyAlgorithm(),
                iterator_to_array(
                    $encrypted->getPacketList()
                        ->whereType(PublicKeyEncryptedSessionKey::class),
                    false,
                ),
            ),
        );
        foreach ([$v4, $v6] as $privateKey) {
            $this->assertSame(
                self::LITERAL_DATA,
                OpenPGP::decryptMessage($encrypted->armor(), [$privateKey])
                    ->getLiteralData()->getData(),
            );
        }

        // one recipient without a post-quantum subkey: no message at all
        $traditional = OpenPGP::generateKey(
            ["Traditional <traditional@example.com>"],
            "password",
            \OpenPGP\Enum\KeyType::Curve25519,
        );
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("post-quantum");
        OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::LITERAL_DATA),
            [$v4->toPublic(), $traditional->toPublic()],
        );
    }
}
