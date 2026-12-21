<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Contracts\Message\SignatureInterface;
use OpenPGP\Enum\{KeyType, SignatureType};
use OpenPGP\Message\Signature;
use OpenPGP\Packet\{LiteralData, PacketList};
use OpenPGP\Packet\Signature as SignaturePacket;
use OpenPGP\Packet\Signature\SignatureExpirationTime;
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for cleartext message.
 */
class CleartextMessageTest extends OpenPGPTestCase
{
    const LITERAL_TEXT = "Hello PHP PG";
    const PASSPHRASE = "password";

    private static string $literalText;

    protected function setUp(): void
    {
        parent::setUp();
        self::$literalText = $this->faker->text();
    }

    public function testSignRsaCleartextMessage()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/RsaPrivateKey.asc")
        )->decrypt(self::PASSPHRASE);
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/RsaPublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::$literalText);

        $signedMessage = $message->sign([$privateKey]);
        $verification = $signedMessage->verify([$publicKey])[0];
        $this->assertSame("184d0dc4f5c532b2", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signedMessage = OpenPGP::readSignedMessage($signedMessage->armor());
        $this->assertSame(self::$literalText, $signedMessage->getText());
        $this->assertTrue($signedMessage->getSignature() instanceof SignatureInterface);

        $signature = $message->signDetached([$privateKey]);
        $verification = $signature->verify(
            [$publicKey],
            LiteralData::fromText(self::$literalText)
        )[0];
        $this->assertSame("184d0dc4f5c532b2", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signature = OpenPGP::readSignature($signature->armor());
        $this->assertSame(
            "184d0dc4f5c532b2",
            $signature->getSigningKeyIds(true)[0]
        );
    }

    public function testSignEcP384CleartextMessage()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/EcP384PrivateKey.asc")
        )->decrypt(self::PASSPHRASE);
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/EcP384PublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::$literalText);

        $signedMessage = $message->sign([$privateKey]);
        $verification = $signedMessage->verify([$publicKey])[0];
        $this->assertSame("b202d9e2eada440c", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signedMessage = OpenPGP::readSignedMessage($signedMessage->armor());
        $this->assertSame(self::$literalText, $signedMessage->getText());
        $this->assertTrue($signedMessage->getSignature() instanceof SignatureInterface);

        $signature = $message->signDetached([$privateKey]);
        $verification = $signature->verify(
            [$publicKey],
            LiteralData::fromText(self::$literalText)
        )[0];
        $this->assertSame("b202d9e2eada440c", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signature = OpenPGP::readSignature($signature->armor());
        $this->assertSame(
            "b202d9e2eada440c",
            $signature->getSigningKeyIds(true)[0]
        );
    }

    public function testSignEcBrainpoolCleartextMessage()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/EcBrainpoolPrivateKey.asc")
        )->decrypt(self::PASSPHRASE);
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/EcBrainpoolPublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::$literalText);

        $signedMessage = $message->sign([$privateKey]);
        $verification = $signedMessage->verify([$publicKey])[0];
        $this->assertSame("1cbcd043db44c5d6", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signedMessage = OpenPGP::readSignedMessage($signedMessage->armor());
        $this->assertSame(self::$literalText, $signedMessage->getText());
        $this->assertTrue($signedMessage->getSignature() instanceof SignatureInterface);

        $signature = $message->signDetached([$privateKey]);
        $verification = $signature->verify(
            [$publicKey],
            LiteralData::fromText(self::$literalText)
        )[0];
        $this->assertSame("1cbcd043db44c5d6", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signature = OpenPGP::readSignature($signature->armor());
        $this->assertSame(
            "1cbcd043db44c5d6",
            $signature->getSigningKeyIds(true)[0]
        );
    }

    public function testSignEcCurve25519CleartextMessage()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/EcCurve25519PrivateKey.asc")
        )->decrypt(self::PASSPHRASE);
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/EcCurve25519PublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::$literalText);

        $signedMessage = $message->sign([$privateKey]);
        $verification = $signedMessage->verify([$publicKey])[0];
        $this->assertSame("bdff135160c56a0b", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signedMessage = OpenPGP::readSignedMessage($signedMessage->armor());
        $this->assertSame(self::$literalText, $signedMessage->getText());
        $this->assertTrue($signedMessage->getSignature() instanceof SignatureInterface);

        $signature = $message->signDetached([$privateKey]);
        $verification = $signature->verify(
            [$publicKey],
            LiteralData::fromText(self::$literalText)
        )[0];
        $this->assertSame("bdff135160c56a0b", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());

        $signature = OpenPGP::readSignature($signature->armor());
        $this->assertSame(
            "bdff135160c56a0b",
            $signature->getSigningKeyIds(true)[0]
        );
    }

    public function testVerifyRsaDetachedSignature()
    {
        $signatureData = <<<EOT
-----BEGIN PGP SIGNATURE-----

iQEzBAEBCAAdFiEE/FAE35RzJ3EH6qYFGE0NxPXFMrIFAmRteUYACgkQGE0NxPXF
MrKi8Qf+JbAo/Pyd9cJo+LUK46sMQpnNVA/fx70BRzlizjN7J4le023eH2q9w8P8
l7ZkDsLXnYRmGT1MKREJ5L6AfKuFBcQliKnMNE+De5HWe7RoZF+o9HnbJA2lGk+L
JEYLk+KacxJh3F+r7qp291tfVO147FqFQMy/BmyZ/j4N5tJ2zCeEDTP71YodpQ8x
dEuzwkzx70EGDNJi3kZwwbuFbyl4fGOZUMrTa1B2gYWB9kiWDsmmf1/PWzEasAWd
LUtBiGHLj5wItiAhT3QpbcjkInIK3S4qLHXWBStzWnkNImtxEspJBTzVpGdi5E1x
8YOcQEQm5lh2VZKoSUUZWS4fL2QmDw==
=HZAt
-----END PGP SIGNATURE-----
EOT;

        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/RsaPublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::LITERAL_TEXT);
        $verification = $message->verifyDetached(
            [$publicKey],
            OpenPGP::readSignature($signatureData)
        )[0];
        $this->assertSame("184d0dc4f5c532b2", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());
    }

    public function testVerifyDetachedSignatureThatExpiresTwoYearsAfterSigning()
    {
        $privateKey = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/RsaPrivateKey.asc")
        )->decrypt(self::PASSPHRASE);
        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/RsaPublicKey.asc")
        );
        $twoYears = 2 * 365 * 24 * 60 * 60;
        $signature = OpenPGP::readSignature(
            (new Signature(new PacketList([
                SignaturePacket::createSignature(
                    $privateKey->getSigningKeyPacket(),
                    SignatureType::Text,
                    LiteralData::fromText(self::LITERAL_TEXT)->getSignBytes(),
                    subpackets: [
                        new SignatureExpirationTime(pack("N", $twoYears)),
                    ],
                    time: new \DateTime("2025-01-01T00:00:00Z")
                ),
            ])))->armor()
        );
        $message = OpenPGP::createCleartextMessage(self::LITERAL_TEXT);

        $verification = $message->verifyDetached(
            [$publicKey],
            $signature,
            new \DateTime("2026-06-01T00:00:00Z")
        )[0];
        $this->assertTrue($verification->isVerified());
        $expirationTime = $verification
            ->getSignaturePacket()
            ->getExpirationTime();
        $this->assertSame(
            (new \DateTime("2027-01-01T00:00:00Z"))->getTimestamp(),
            $expirationTime->getTimestamp()
        );

        $verification = $message->verifyDetached(
            [$publicKey],
            $signature,
            new \DateTime("2027-06-01T00:00:00Z")
        )[0];
        $this->assertFalse($verification->isVerified());
        $this->assertStringStartsWith(
            "Signature is expired at",
            $verification->getVerificationError()
        );
    }

    public function testVerifyDsaDetachedSignature()
    {
        $this->allowDsa();
        $signatureData = <<<EOT
-----BEGIN PGP SIGNATURE-----

iHUEAREIAB0WIQQ+V5E9X2zL25Ai997jsR1kIkigkgUCZG2CrQAKCRDjsR1kIkig
kneoAP489LyfdbNVnioC3zxMZp9x8oZ7JJrgcPnG1w9aWPwG5wD6A+OitTJwZZ9q
Y3EO7nnFH11dL7kVBegzI7sgpUCU3tM=
=m+3P
-----END PGP SIGNATURE-----
EOT;

        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/DsaPublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::LITERAL_TEXT);
        $verification = $message->verifyDetached(
            [$publicKey],
            OpenPGP::readSignature($signatureData)
        )[0];
        $this->assertSame("e3b11d642248a092", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());
    }

    public function testVerifyEcP384DetachedSignature()
    {
        $signatureData = <<<EOT
-----BEGIN PGP SIGNATURE-----

iJUEARMJAB0WIQQFwIVJLRT5CXbnwrayAtni6tpEDAUCZG2C7gAKCRCyAtni6tpE
DD8hAX47oeQbDCDll9NbFL/xqPIQ1znvhE1pLGWPERmjgBo2Vu8DhyVWxrpXK/dH
1WhG9bkBf0ek1prVD0qOHogUfrC20GLZNmICf/7Rv29wzowcDWQ0mUkE+K3xCAqf
xRtw3Ue2xQ==
=iwlD
-----END PGP SIGNATURE-----
EOT;

        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/EcP384PublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::LITERAL_TEXT);
        $verification = $message->verifyDetached(
            [$publicKey],
            OpenPGP::readSignature($signatureData)
        )[0];
        $this->assertSame("b202d9e2eada440c", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());
    }

    public function testVerifyEcBrainpoolDetachedSignature()
    {
        $signatureData = <<<EOT
-----BEGIN PGP SIGNATURE-----

iHUEARMIAB0WIQQG/uMIXUbcAHwOwvAcvNBD20TF1gUCZG2DKgAKCRAcvNBD20TF
1gksAP9LYrhDj73q/+KOX9LX89EKucIfgNlmTIrNrrsjl3ZqrAD/Ub+cYenjoBTZ
d9EnxROMwB49IamBzqeeTtdcY7yzAPY=
=YOpZ
-----END PGP SIGNATURE-----
EOT;

        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/EcBrainpoolPublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::LITERAL_TEXT);
        $verification = $message->verifyDetached(
            [$publicKey],
            OpenPGP::readSignature($signatureData)
        )[0];
        $this->assertSame("1cbcd043db44c5d6", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());
    }

    public function testVerifyEcCurve25519DetachedSignature()
    {
        $signatureData = <<<EOT
-----BEGIN PGP SIGNATURE-----

iHUEARYKAB0WIQQcQRbrK1jPoZbFfdu9/xNRYMVqCwUCZG2DWgAKCRC9/xNRYMVq
CyoSAQDLIMzAp/WoKxBnKAa0iejLSGFFoxeDvRyPNX+Et8OffwD/ePQeePF9ECRZ
68atBvRWzqhY2jiGZkSj7DyRh69zuAw=
=5g6W
-----END PGP SIGNATURE-----
EOT;

        $publicKey = OpenPGP::readPublicKey(
            file_get_contents("tests/Data/EcCurve25519PublicKey.asc")
        );
        $message = OpenPGP::createCleartextMessage(self::LITERAL_TEXT);
        $verification = $message->verifyDetached(
            [$publicKey],
            OpenPGP::readSignature($signatureData)
        )[0];
        $this->assertSame("bdff135160c56a0b", $verification->getKeyId(true));
        $this->assertTrue($verification->isVerified());
    }

    public function testSignCleartextMessageWithV6Key()
    {
        Config::presetRFC9580();

        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(1);
        $passphrase = $this->faker->unique()->password();
        $userId = implode([$name, "($comment)", "<$email>"]);
        $privateKey = OpenPGP::generateKey(
            [$userId],
            $passphrase,
            KeyType::Rsa
        );
        $publicKey = $privateKey->toPublic();
        $message = OpenPGP::createCleartextMessage(self::$literalText);

        $signedMessage = $message->sign([$privateKey]);
        $this->assertSame(
            6,
            $signedMessage->getSignature()->getPackets()[0]->getVersion()
        );

        $verification = $signedMessage->verify([$publicKey])[0];
        $this->assertTrue($verification->isVerified());

        $signature = $message->signDetached([$privateKey]);
        $this->assertSame(6, $signature->getPackets()[0]->getVersion());

        $verification = $message->verifyDetached([$publicKey], $signature)[0];
        $this->assertTrue($verification->isVerified());

        $verification = $signature->verifyCleartext([$publicKey], $message)[0];
        $this->assertTrue($verification->isVerified());

        Config::presetRFC4880();
    }
}
