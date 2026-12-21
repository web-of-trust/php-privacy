<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\{
    AeadAlgorithm,
    EcAlgorithm,
    HashAlgorithm,
    KeyFlag,
    KeyType,
    RSAKeySize,
    SignatureType,
    SupportFeature,
    SymmetricAlgorithm,
};
use OpenPGP\Key\PublicKey;
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, Signature, UserID};
use OpenPGP\Packet\Signature\{
    Features,
    KeyFlags,
    PreferredAeadCiphers,
    PreferredHashAlgorithms,
};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the preferences of the recipient: the hash algorithm
 * of a signature (RFC 9580, section 5.2.3.16) and the pair of symmetric
 * and AEAD algorithm of a version 2 SEIPD packet (section 5.2.3.15), when
 * the preferences stand in the self-signature of a version 4 key.
 */
class RecipientPreferencesTest extends OpenPGPTestCase
{
    public function testSignatureUsesTheHashTheRecipientPrefers(): void
    {
        $signer = self::key(KeyType::Rsa);
        foreach ([HashAlgorithm::Sha384, HashAlgorithm::Sha512] as $hash) {
            $recipient = self::withPreferences(self::key(KeyType::Ecc), [
                new PreferredHashAlgorithms(chr($hash->value)),
            ]);
            $signature = OpenPGP::createLiteralMessage("Hello")
                ->signDetached([$signer], [$recipient]);
            $this->assertSame(
                $hash,
                $signature->getPackets()[0]->getHashAlgorithm(),
            );
        }
    }

    public function testSeipdV2UsesThePairTheRecipientPrefers(): void
    {
        $key = self::key(KeyType::Ecc);
        $recipient = self::withPreferences($key, [
            Features::fromFeatures(SupportFeature::Version2SEIPD->value),
            new PreferredAeadCiphers(
                chr(SymmetricAlgorithm::Aes128->value) .
                    chr(AeadAlgorithm::Ocb->value),
            ),
        ]);
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            [$recipient],
        );
        $sessionKey = EncryptedMessage::decryptSessionKey(
            $message->getPacketList(),
            [$key],
            [],
        );
        $this->assertSame(SymmetricAlgorithm::Aes128, $sessionKey->getSymmetric());
        $this->assertSame(AeadAlgorithm::Ocb, $sessionKey->getAead());
    }

    public function testTwoRecipientsMeetAtTheImplicitPair(): void
    {
        $keys = [self::key(KeyType::Ecc), self::key(KeyType::Ecc)];
        $recipients = [];
        foreach (
            [[SymmetricAlgorithm::Aes256, AeadAlgorithm::Gcm], [SymmetricAlgorithm::Aes256, AeadAlgorithm::Eax]]
            as $i => [$symmetric, $aead]
        ) {
            $recipients[] = self::withPreferences($keys[$i], [
                Features::fromFeatures(SupportFeature::Version2SEIPD->value),
                new PreferredAeadCiphers(chr($symmetric->value) . chr($aead->value)),
            ]);
        }
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            $recipients,
        );
        $sessionKey = EncryptedMessage::decryptSessionKey(
            $message->getPacketList(),
            [$keys[0]],
            [],
        );
        // RFC 9580, section 5.2.3.15: AES-128 with OCB is implicitly listed
        $this->assertSame(SymmetricAlgorithm::Aes128, $sessionKey->getSymmetric());
        $this->assertSame(AeadAlgorithm::Ocb, $sessionKey->getAead());
    }

    public function testEncryptAndSignUsesTheHashTheRecipientPrefers(): void
    {
        $signer = self::key(KeyType::Rsa);
        $key = self::key(KeyType::Ecc);
        $recipient = self::withPreferences($key, [
            new PreferredHashAlgorithms(chr(HashAlgorithm::Sha512->value)),
        ]);
        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            [$recipient],
            signingKeys: [$signer],
        );
        $this->assertSame(
            HashAlgorithm::Sha512,
            $message
                ->decrypt([$key])
                ->getSignature()
                ->getPackets()[0]
                ->getHashAlgorithm(),
        );
    }

    public function testUnknownHashNumberIsPassedOver(): void
    {
        $signer = self::key(KeyType::Rsa);
        $recipient = self::withPreferences(self::key(KeyType::Ecc), [
            new PreferredHashAlgorithms(
                chr(99) . chr(HashAlgorithm::Sha384->value),
            ),
        ]);
        $signature = OpenPGP::createLiteralMessage("Hello")
            ->signDetached([$signer], [$recipient]);
        $this->assertSame(
            HashAlgorithm::Sha384,
            $signature->getPackets()[0]->getHashAlgorithm(),
        );
    }

    public function testPairsTheLibraryCannotEncryptWithArePassedOver(): void
    {
        $key = self::key(KeyType::Ecc);
        $result = [];
        foreach (
            [
                SymmetricAlgorithm::Plaintext,
                SymmetricAlgorithm::Idea,
                SymmetricAlgorithm::TripleDes,
                SymmetricAlgorithm::Cast5,
                SymmetricAlgorithm::Blowfish,
            ]
            as $symmetric
        ) {
            $recipient = self::withPreferences($key, [
                Features::fromFeatures(SupportFeature::Version2SEIPD->value),
                new PreferredAeadCiphers(
                    chr($symmetric->value) .
                        chr(AeadAlgorithm::Ocb->value) .
                        chr(SymmetricAlgorithm::Aes256->value) .
                        chr(AeadAlgorithm::Gcm->value),
                ),
            ]);
            $message = OpenPGP::encrypt(
                OpenPGP::createLiteralMessage("Hello"),
                [$recipient],
            );
            $sessionKey = EncryptedMessage::decryptSessionKey(
                $message->getPacketList(),
                [$key],
                [],
            );
            $result[$symmetric->name] =
                $sessionKey->getSymmetric()->name . "/" .
                $sessionKey->getAead()?->name;
        }
        $this->assertSame(
            array_fill_keys(
                ["Plaintext", "Idea", "TripleDes", "Cast5", "Blowfish"],
                "Aes256/Gcm",
            ),
            $result,
        );
    }

    private static function key(KeyType $type): PrivateKeyInterface
    {
        return OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["preferences <preferences@example.org>"],
                "password",
                $type,
                RSAKeySize::Normal,
                EcAlgorithm::Ed25519,
                time: new \DateTime("-1 hour"),
            )->armor(),
            "password",
        );
    }

    /**
     * The certificate of the key with a newer self-signature of its user
     * ID that carries the given preferences.
     */
    private static function withPreferences(
        PrivateKeyInterface $key,
        array $preferences,
    ): PublicKey {
        $userID = $key->getPrimaryUser()->getUserIDPacket();
        $certification = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::CertPositive,
            implode([
                $key->getSecretKeyPacket()->getSignBytes(),
                $userID->getSignBytes(),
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
        $index = array_search($userID, $packets, true);
        array_splice($packets, $index + 1, 0, [$certification]);
        return PublicKey::fromBytes((new PacketList($packets))->encode());
    }
}
