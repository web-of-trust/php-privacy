<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\{
    EcAlgorithm,
    HashAlgorithm,
    KeyFlag,
    KeyType,
    RSAKeySize,
    SignatureType,
    SymmetricAlgorithm,
};
use OpenPGP\Key\PublicKey;
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, Signature};
use OpenPGP\Packet\Signature\{KeyFlags, PreferredSymmetricAlgorithms};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a recipient that prefers ciphers that must not be
 * used for encryption (RFC 9580, section 9.3): they are passed over, and
 * AES-128, tacitly at the end of every preference list (section 12.2),
 * is taken if no listed cipher is left.
 */
class LegacyCipherPreferenceTest extends OpenPGPTestCase
{
    public function testOnlyTripleDesGivesAes128(): void
    {
        $this->assertSame(
            SymmetricAlgorithm::Aes128,
            self::symmetricFor([SymmetricAlgorithm::TripleDes]),
        );
    }

    public function testOnlyIdeaAndCast5GivesAes128(): void
    {
        $this->assertSame(
            SymmetricAlgorithm::Aes128,
            self::symmetricFor([
                SymmetricAlgorithm::Idea,
                SymmetricAlgorithm::Cast5,
            ]),
        );
    }

    public function testListedCipherAfterTripleDesIsTaken(): void
    {
        $this->assertSame(
            SymmetricAlgorithm::Aes256,
            self::symmetricFor([
                SymmetricAlgorithm::TripleDes,
                SymmetricAlgorithm::Aes256,
            ]),
        );
    }

    public function testFirstListedCipherIsTaken(): void
    {
        $this->assertSame(
            SymmetricAlgorithm::Aes192,
            self::symmetricFor([
                SymmetricAlgorithm::Aes192,
                SymmetricAlgorithm::Aes256,
            ]),
        );
    }

    /**
     * Encrypt "Hello" to the key with the given preferred ciphers and
     * return the cipher of the session key.
     */
    private static function symmetricFor(array $symmetrics): SymmetricAlgorithm
    {
        $key = self::key();
        $recipient = self::withPreferences($key, [
            new PreferredSymmetricAlgorithms(
                implode(
                    array_map(
                        static fn($symmetric) => chr($symmetric->value),
                        $symmetrics,
                    ),
                ),
            ),
        ]);
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            [$recipient],
        );
        return EncryptedMessage::decryptSessionKey(
            $message->getPacketList(),
            [$key],
            [],
        )->getSymmetric();
    }

    private static function key(): PrivateKeyInterface
    {
        return OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["preferences <preferences@example.org>"],
                "password",
                KeyType::Ecc,
                RSAKeySize::Normal,
                EcAlgorithm::Ed25519,
                time: new \DateTime("-1 hour"),
            )->armor(),
            "password",
        );
    }

    /**
     * The certificate of the key with a newer self-signature of its user
     * Id that carries the given preferences.
     */
    private static function withPreferences(
        PrivateKeyInterface $key,
        array $preferences,
    ): PublicKey {
        $userId = $key->getPrimaryUser()->getUserIdPacket();
        $certification = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::CertPositive,
            implode([
                $key->getSecretKeyPacket()->getSignBytes(),
                $userId->getSignBytes(),
            ]),
            HashAlgorithm::Sha256,
            [
                KeyFlags::fromFlags(
                    KeyFlag::CertifyKeys->value | KeyFlag::SignData->value,
                ),
                ...$preferences,
            ],
        );
        $packets = $key->toPublic()->getPacketList()->getPackets();
        $index = array_search($userId, $packets, true);
        array_splice($packets, $index + 1, 0, [$certification]);
        return PublicKey::fromBytes((new PacketList($packets))->encode());
    }
}
