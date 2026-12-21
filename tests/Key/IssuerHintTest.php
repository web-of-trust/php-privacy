<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Enum\{
    EcAlgorithm,
    HashAlgorithm,
    KeyAlgorithm,
    KeyFlag,
    KeyType,
    SignatureType,
};
use OpenPGP\Key\PublicKey;
use OpenPGP\Message\Signature as SignatureMessage;
use OpenPGP\Packet\{PacketList, Signature};
use OpenPGP\Packet\Signature\{
    EmbeddedSignature,
    IssuerKeyId,
    KeyFlags,
    SignatureCreationTime,
};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for issuer subpackets as hints (RFC 9580, sections
 * 5.2.3.12 and 5.2.3.35): a signature that names a wrong key besides the
 * right one, and a binding signature with a second embedded signature
 * that is not the primary key binding signature of the subkey.
 */
class IssuerHintTest extends OpenPGPTestCase
{
    const FAKE_KEY_ID = "\xaa\xaa\xbb\xbb\xcc\xcc\xdd\xdd";

    public function testDetachedSignatureWithAFakeIssuerAfterTheRightOne(): void
    {
        $key = self::key();
        $literal = OpenPGP::createLiteralMessage("Hello")->getLiteralData();
        $packet = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::Binary,
            $literal->getSignBytes(),
            HashAlgorithm::Sha256,
            [IssuerKeyId::fromKeyId(self::FAKE_KEY_ID)],
        );
        $verification = (new SignatureMessage(new PacketList([$packet])))
            ->verify([$key->toPublic()], $literal)[0];
        $this->assertTrue($verification->isVerified());
    }

    public function testBindingSignatureWithAFakeIssuer(): void
    {
        [$key, $subkey] = self::keyAndSigningSubkey();
        $cert = self::certWithBinding(
            $key,
            $subkey,
            [self::backsig($key, $subkey)],
            [IssuerKeyId::fromKeyId(self::FAKE_KEY_ID)],
        );
        $this->assertSame(
            $subkey->getKeyId(),
            $cert->getSigningKeyPacket()->getKeyId(),
        );
    }

    public function testBacksigWithAFakeIssuer(): void
    {
        [$key, $subkey] = self::keyAndSigningSubkey();
        $cert = self::certWithBinding($key, $subkey, [
            self::backsig($key, $subkey, [
                IssuerKeyId::fromKeyId(self::FAKE_KEY_ID),
            ]),
        ]);
        $this->assertSame(
            $subkey->getKeyId(),
            $cert->getSigningKeyPacket()->getKeyId(),
        );
    }

    public function testBacksigThatNamesThePrimaryKeyAsIssuer(): void
    {
        [$key, $subkey] = self::keyAndSigningSubkey();
        $cert = self::certWithBinding($key, $subkey, [
            self::backsig($key, $subkey, [
                IssuerKeyId::fromKeyId($key->getKeyId()),
            ]),
        ]);
        $this->assertSame(
            $subkey->getKeyId(),
            $cert->getSigningKeyPacket()->getKeyId(),
        );
    }

    public function testBacksigFollowedByAFakeBacksig(): void
    {
        [$key, $subkey] = self::keyAndSigningSubkey();
        // made by the primary key, not the subkey
        $fake = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::KeyBinding,
            implode([
                $key->getSecretKeyPacket()->getSignBytes(),
                $subkey->getSignBytes(),
            ]),
            HashAlgorithm::Sha256,
        );
        $cert = self::certWithBinding($key, $subkey, [
            self::backsig($key, $subkey),
            $fake,
        ]);
        $this->assertSame(
            $subkey->getKeyId(),
            $cert->getSigningKeyPacket()->getKeyId(),
        );
    }

    public function testTwoSigningSubkeysNamedInEitherOrder(): void
    {
        [$key, $first, $second] = self::keyAndTwoSigningSubkeys();
        $literal = OpenPGP::createLiteralMessage("Hello")->getLiteralData();
        $result = [];
        foreach (["first" => $first, "second" => $second] as $name => $signer) {
            foreach (
                [
                    "first, second" => [$first, $second],
                    "second, first" => [$second, $first],
                ]
                as $order => $named
            ) {
                $packet = self::signedWithHints(
                    $signer,
                    array_map(static fn($subkey) => $subkey->getKeyId(), $named),
                    $literal->getSignBytes(),
                );
                $result["by {$name}, names {$order}"] = (new SignatureMessage(
                    new PacketList([$packet]),
                ))->verify([$key->toPublic()], $literal)[0]->isVerified();
            }
        }
        $this->assertSame(
            [
                "by first, names first, second" => true,
                "by first, names second, first" => true,
                "by second, names first, second" => true,
                "by second, names second, first" => true,
            ],
            $result,
        );
    }

    /**
     * A binary signature whose hashed area names exactly the given key Ids
     * as issuers, in this order, made with the private helpers of the
     * signature packet.
     */
    private static function signedWithHints(
        SecretKeyPacketInterface $signer,
        array $keyIds,
        string $data,
    ): Signature {
        $call = static fn(string $method, ...$args) => (new \ReflectionMethod(
            Signature::class,
            $method,
        ))->invoke(null, ...$args);
        $hash = HashAlgorithm::Sha256;
        $subpackets = [
            SignatureCreationTime::fromTime(new \DateTime()),
            ...array_map(IssuerKeyId::fromKeyId(...), $keyIds),
        ];
        $signatureData = implode([
            chr(4),
            chr(SignatureType::Binary->value),
            chr($signer->getKeyAlgorithm()->value),
            chr($hash->value),
            $call("subpacketsToBytes", $subpackets),
        ]);
        $message = implode([
            $data,
            $signatureData,
            $call("calculateTrailer", 4, strlen($signatureData)),
        ]);
        return Signature::fromBytes(
            (new Signature(
                4,
                SignatureType::Binary,
                $signer->getKeyAlgorithm(),
                $hash,
                substr($hash->hash($message), 0, 2),
                "",
                $call("signMessage", $signer, $hash, $message),
                $subpackets,
            ))->toBytes(),
        );
    }

    private static function keyAndTwoSigningSubkeys(): array
    {
        $key = OpenPGP::encryptPrivateKey(self::key(), "password");
        for ($i = 0; $i < 2; $i++) {
            $key = $key->addSubkey(
                "password",
                KeyAlgorithm::EdDsaLegacy,
                curve: EcAlgorithm::Ed25519,
                forSigning: true,
            );
        }
        $key = OpenPGP::decryptPrivateKey($key->armor(), "password");
        $subkeys = [];
        foreach ($key->getSubkeys() as $subkey) {
            if ($subkey->isSigningKey()) {
                $subkeys[] = $subkey->getKeyPacket();
            }
        }
        self::assertCount(2, $subkeys);
        return [$key, ...$subkeys];
    }

    private static function key(): PrivateKeyInterface
    {
        return OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["issuer <issuer@example.org>"],
                "password",
                KeyType::Ecc,
                curve: EcAlgorithm::Ed25519,
            )->armor(),
            "password",
        );
    }

    private static function keyAndSigningSubkey(): array
    {
        $key = self::key();
        $withSubkey = OpenPGP::decryptPrivateKey(
            OpenPGP::encryptPrivateKey($key, "password")
                ->addSubkey(
                    "password",
                    KeyAlgorithm::EdDsaLegacy,
                    curve: EcAlgorithm::Ed25519,
                    forSigning: true,
                )
                ->armor(),
            "password",
        );
        foreach ($withSubkey->getSubkeys() as $subkey) {
            if ($subkey->getKeyAlgorithm() === KeyAlgorithm::EdDsaLegacy) {
                return [$key, $subkey->getKeyPacket()];
            }
        }
        self::fail("No signing subkey.");
    }

    private static function backsig(
        PrivateKeyInterface $key,
        SecretKeyPacketInterface $subkey,
        array $subpackets = [],
    ): Signature {
        return Signature::createSignature(
            $subkey,
            SignatureType::KeyBinding,
            implode([
                $key->getSecretKeyPacket()->getSignBytes(),
                $subkey->getSignBytes(),
            ]),
            HashAlgorithm::Sha256,
            $subpackets,
        );
    }

    /**
     * The certificate of the key with the subkey bound by a binding
     * signature that embeds the given signatures.
     */
    private static function certWithBinding(
        PrivateKeyInterface $key,
        SecretKeyPacketInterface $subkey,
        array $embedded,
        array $subpackets = [],
    ): PublicKey {
        $binding = Signature::createSignature(
            $key->getSecretKeyPacket(),
            SignatureType::SubkeyBinding,
            implode([
                $key->getSecretKeyPacket()->getSignBytes(),
                $subkey->getSignBytes(),
            ]),
            HashAlgorithm::Sha256,
            [
                KeyFlags::fromFlags(KeyFlag::SignData->value),
                ...array_map(EmbeddedSignature::fromSignature(...), $embedded),
                ...$subpackets,
            ],
        );
        return PublicKey::fromBytes(
            (new PacketList([
                ...$key->toPublic()->getPacketList()->getPackets(),
                $subkey->getPublicKey(),
                $binding,
            ]))->encode(),
        );
    }
}
