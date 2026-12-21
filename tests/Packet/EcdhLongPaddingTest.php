<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyInterface;
use OpenPGP\Enum\{EcAlgorithm, KekSize, KeyType, SymmetricAlgorithm};
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{
    PacketList,
    PublicKeyEncryptedSessionKey,
    SymEncryptedIntegrityProtectedData,
};
use OpenPGP\KeyMaterial\EcDhPublicKeyMaterial;
use OpenPGP\SessionKey\{KeyWrapper, SessionKey};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for an ECDH session key padded to 40 octets in total,
 * which RFC 9580, section 11.5 allows the sender (21 octets of padding
 * for AES-128 in a version 3 PKESK). Sequoia and PGPainless write this.
 */
class EcdhLongPaddingTest extends OpenPGPTestCase
{
    public function testPaddingTo40OctetsIsRead(): void
    {
        [$key, $message, $sessionKey] = self::messageWithAes128();
        $pkesk = self::pkesk($key, $sessionKey, 40);
        $decrypted = (new EncryptedMessage(
            new PacketList([$pkesk, $message->getEncryptedPacket()]),
        ))->decrypt([$key]);
        $this->assertSame("Hello", $decrypted->getLiteralData()->getData());
    }

    public function testPaddingWithUnequalOctetsIsRejected(): void
    {
        [$key, $message, $sessionKey] = self::messageWithAes128();
        $pkesk = self::pkesk($key, $sessionKey, 40, tamper: true);
        $this->expectException(\RuntimeException::class);
        (new EncryptedMessage(
            new PacketList([$pkesk, $message->getEncryptedPacket()]),
        ))->decrypt([$key]);
    }

    public function testZeroLengthPaddingIsRejected(): void
    {
        [$key, $message, $sessionKey] = self::messageWithAes128();
        // 19 octets of session key data, 5 octets of zero
        $pkesk = self::pkesk($key, $sessionKey, 24, zero: true);
        $this->expectException(\RuntimeException::class);
        (new EncryptedMessage(
            new PacketList([$pkesk, $message->getEncryptedPacket()]),
        ))->decrypt([$key]);
    }

    public function testPaddingAsLongAsTheWholeValueIsRejected(): void
    {
        [$key, $message, $sessionKey] = self::messageWithAes128();
        $pkesk = self::pkesk($key, $sessionKey, 24, whole: true);
        $this->expectException(\RuntimeException::class);
        (new EncryptedMessage(
            new PacketList([$pkesk, $message->getEncryptedPacket()]),
        ))->decrypt([$key]);
    }

    public function testWritingPadsAtMost8Octets(): void
    {
        [$key, $message] = self::messageWithAes128();
        // 1 + 16 + 2 octets, padded to 24, wrapped to 32 octets
        // (2 octets of MPI length and 33 octets of ephemeral point first)
        $pkesk = $message->getPacketList()->whereType(
            PublicKeyEncryptedSessionKey::class,
        )->getPackets()[0];
        $bytes = $pkesk->getSessionKeyCryptor()->toBytes();
        $offset = 2 + 33;
        $this->assertSame(32, ord($bytes[$offset]));
    }

    /**
     * A key with an ECDH subkey and a version 1 SEIPD packet with an
     * AES-128 session key, as Sequoia writes it for a key that prefers
     * AES-128.
     */
    private static function messageWithAes128(): array
    {
        $key = OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["ecdh user <ecdh@example.org>"],
                "password",
                KeyType::Ecc,
                curve: EcAlgorithm::Ed25519,
            )->armor(),
            "password",
        );
        $sessionKey = SessionKey::produceKey(SymmetricAlgorithm::Aes128);
        $seipd = SymEncryptedIntegrityProtectedData::encryptPacketsWithSessionKey(
            $sessionKey,
            OpenPGP::createLiteralMessage("Hello")->getPacketList(),
        );
        $message = new EncryptedMessage(
            new PacketList([
                PublicKeyEncryptedSessionKey::encryptSessionKey(
                    $key->toPublic()->getEncryptionKeyPacket(),
                    $sessionKey,
                ),
                $seipd,
            ]),
        );
        return [$key, $message, $sessionKey];
    }

    /**
     * Wrap the session key to the ECDH subkey as described in
     * RFC 9580, section 11.5, padded to the given length.
     */
    private static function pkesk(
        PrivateKeyInterface $key,
        SessionKeyInterface $sessionKey,
        int $paddedLength,
        bool $tamper = false,
        bool $zero = false,
        bool $whole = false,
    ): PublicKeyEncryptedSessionKey {
        $keyPacket = $key->toPublic()->getEncryptionKeyPacket();
        $material = $keyPacket->getKeyMaterial();
        self::assertInstanceOf(EcDhPublicKeyMaterial::class, $material);

        $recipient = substr($material->getQ()->toBytes(), 1);
        $ephemeralSecret = random_bytes(32);
        $ephemeral = sodium_crypto_scalarmult_base($ephemeralSecret);
        $shared = sodium_crypto_scalarmult($ephemeralSecret, $recipient);

        $oid = EcAlgorithm::Curve25519->encodeOid();
        $param = implode([
            chr(strlen($oid)),
            $oid,
            "\x12\x03",
            chr($material->getReserved()),
            chr($material->getKdfHash()->value),
            chr($material->getKdfSymmetric()->value),
            "Anonymous Sender    ",
            $keyPacket->getFingerprint(),
        ]);
        $kekSize = $material->getKdfSymmetric()->keySizeInByte();
        $kek = substr(
            $material->getKdfHash()->hash(
                implode([pack("N", 1), $shared, $param]),
            ),
            0,
            $kekSize,
        );

        $plain = implode([
            chr($sessionKey->getSymmetric()->value),
            $sessionKey->getEncryptionKey(),
            $sessionKey->computeChecksum(),
        ]);
        $n = $paddedLength - strlen($plain);
        $padded = $plain . str_repeat(chr($n), $n);
        if ($tamper) {
            $padded[strlen($plain)] = chr($n - 1);
        }
        if ($zero) {
            $padded = $plain . str_repeat("\x00", $n);
        }
        if ($whole) {
            $padded = str_repeat(chr($paddedLength), $paddedLength);
        }
        $wrapped = KeyWrapper::AesKeyWrapper(KekSize::from($kekSize))->wrap(
            $kek,
            $padded,
        );

        $point = "\x40" . $ephemeral;
        return PublicKeyEncryptedSessionKey::fromBytes(
            implode([
                "\x03",
                $keyPacket->getKeyID(),
                "\x12",
                pack("n", 263),
                $point,
                chr(strlen($wrapped)),
                $wrapped,
            ]),
        );
    }
}
