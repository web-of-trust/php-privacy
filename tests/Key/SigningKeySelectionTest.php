<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\{
    EcAlgorithm,
    HashAlgorithm,
    KeyAlgorithm,
    KeyFlag,
    KeyType,
    SignatureType,
};
use OpenPGP\Key\PrivateKey;
use OpenPGP\Packet\{PacketList, SecretSubkey, Signature};
use OpenPGP\Packet\Signature\{
    EmbeddedSignature,
    KeyFlags,
    SignatureExpirationTime,
};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the choice of the key to sign with. A signing subkey
 * is used if its secret is available and its primary key binding
 * signature is present and verifies; otherwise the primary key signs if
 * it may.
 */
class SigningKeySelectionTest extends OpenPGPTestCase
{
    /**
     * Made by another implementation: primary key Ed25519 with the key
     * flags S and C, a signing subkey Ed25519 whose secret was removed.
     */
    const PLACEHOLDER_SUBKEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEaxmgyxYJKwYBBAHaRw8BAQdA+IYGFFNjVab5NyurfAVpCteR0J/hSwNDxpYC
6M4dUBAAAQD7jGjBrglA/hfsCZPOmnyhYoBfGT+TZCGxQZMYCpVMew5+tDNQbGFj
ZWhvbGRlciBTdWJrZXkgPHBsYWNlaG9sZGVyLXN1YmtleUBleGFtcGxlLm9yZz6I
kwQTFgoAOxYhBKDxtAf+fJaCwDkogA17lYamjgizBQJrGaDLAhsDBQsJCAcCAiIC
BhUKCQgLAgQWAgMBAh4HAheAAAoJEA17lYamjgiz61YA/1qmctdyBptDkIusVPwH
d1tDIQ8ggMnC7xwue9WjbJ5yAQDAREF3QVuu3lFBeWF+7PJNOr6TB4Van2JEQbbL
9qNND5w7BGsZoMsWCSsGAQQB2kcPAQEHQNx29fASHTxfLOBjM0EThzDkXtFY4nzO
LutDU2cE1zC1/wBlAEdOVQGI7wQYFgoAIBYhBKDxtAf+fJaCwDkogA17lYamjgiz
BQJrGaDLAhsCAIEJEA17lYamjgizdiAEGRYKAB0WIQTIw5L4QMlcbLA99lwEM0dq
7cSpIAUCaxmgywAKCRAEM0dq7cSpIG+vAQDKrWMENNwMZ31fmF2ODYGGR635RarU
WbBIHKlgPPF/7gEA/HQrOWjrgq37gpWNcfNRpMrCk3FnNOaXxgGR8o55xwSKmQEA
xBY8tf0QX97itMhW1fdc7KHuTWI9AXnqyTJaYxYJ/XwBAOWQF+71FdF/P/QmEDwe
aQlU+zkW5h4oiQwMp732df0K
=LNM1
-----END PGP PRIVATE KEY BLOCK-----
EOT;
    const PLACEHOLDER_PRIMARY_KEY_ID = "0d7b9586a68e08b3";

    /**
     * The key of SigningSubkeyTest (primary key with the key flag C only)
     * with the secret of the signing subkey removed.
     */
    const CERTIFY_ONLY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEaxmJEBYJKwYBBAHaRw8BAQdAUf7OxCHFECcTvBlU2GYfcl0e//qn7FpixpOM
5ikGuq0AAP9/yxBzUzksWKGy0+wlW2kqqvqqt6nQOpxEsSW3PHROtBDYtCtTaWdu
aW5nIFN1YmtleSA8c2lnbmluZy1zdWJrZXlAZXhhbXBsZS5vcmc+iJMEExYKADsW
IQRs9mMo5hbW61cRQbZpZoe4a+QMPQUCaxmJEAIbAQULCQgHAgIiAgYVCgkICwIE
FgIDAQIeBwIXgAAKCRBpZoe4a+QMPbyPAP9y9PTa500h3zWiW2D4QHiPZ85b+RaH
S3XmL1k/oeHfrgEAkSHk5MQWfX/9M/zPP9nH1UKYy1ITaPTfB43iRxGbUg2cOwRr
GYkQFgkrBgEEAdpHDwEBB0DOdOXo5pvXqweSEm31iPbzk7rSkUX0Jub8thLqT3Ux
iP8AZQBHTlUBiO8EGBYKACAWIQRs9mMo5hbW61cRQbZpZoe4a+QMPQUCaxmJEAIb
AgCBCRBpZoe4a+QMPXYgBBkWCgAdFiEEmiFkGUx8sNWie64MyQwPFEaSgfYFAmsZ
iRAACgkQyQwPFEaSgfYzOgD9GGfW9y5FWbtkSdCyWD/LQgVnMFtVq+cjP9iavQiR
2KcA/05ZJGQ/NX960M5Rw1u4blbjICOfOZTrgFwgnSuhBiMAXK8BANNzRG3IyYWQ
RTK6lAtAW34CrrnUEkxcyNJ9z7DPH3yNAQDxRqFfRGC0CmNVEOJUyt5yV5/0Dkyw
Skmzg8lG8oHUBpxdBGsZiRASCisGAQQBl1UBBQEBB0C4h08xYRxRLV0lDn65J/eN
3/OxCjKNwYWfmwS6/3ZWEwMBCAcAAP9LcPrKrJY5PKSIpiU6Qko3TIYPUSO8h3WA
eM9W6s0P4A/5iHgEGBYKACAWIQRs9mMo5hbW61cRQbZpZoe4a+QMPQUCaxmJEAIb
DAAKCRBpZoe4a+QMPbznAP0Ul4pyiUPAG9AOe9ekWPVfJeGSHUR+yDUlsIemcaaD
uwEAzRV7P6lgV2tz9cTT5jlsow41PVGlR5mpAW+sl7vwDQg=
=HwIY
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    public function testSubkeySignsForAPrimaryKeyThatMaySign(): void
    {
        $key = self::withSubkeys(self::key(), ["-3 hours"]);
        $this->assertSame(self::signingSubkeyIds($key), [self::signedBy($key)]);
    }

    public function testNewerOfTwoSigningSubkeysSigns(): void
    {
        $key = self::withSubkeys(self::key(), ["-3 hours", "-2 hours"]);
        $newest = null;
        foreach ($key->getSubkeys() as $subkey) {
            if (
                $subkey->isSigningKey() &&
                ($newest === null ||
                    $subkey->getCreationTime() > $newest->getCreationTime())
            ) {
                $newest = $subkey;
            }
        }
        $this->assertCount(2, self::signingSubkeyIds($key));
        $this->assertSame($newest->getKeyId(), self::signedBy($key));
    }

    public function testPrimaryKeySignsWhenTheSubkeyIsExpired(): void
    {
        $key = self::withSubkeys(self::key(), ["-3 hours"], keyExpiry: 3600);
        $this->assertSame($key->getKeyId(), self::signedBy($key));
    }

    public function testPrimaryKeySignsWhenTheSubkeyIsRevoked(): void
    {
        $key = self::withSubkeys(self::key(), ["-3 hours"]);
        $key = $key->revokeSubkey(
            self::signingSubkeyIds($key)[0],
            time: new \DateTime("-1 hour"),
        );
        $this->assertSame($key->getKeyId(), self::signedBy($key));
    }

    public function testPrimaryKeySignsWhenTheBackSignatureIsMissing(): void
    {
        $key = self::withBinding(self::key(), withBackSignature: false);
        $this->assertCount(1, self::signingSubkeyIds($key));
        $this->assertSame($key->getKeyId(), self::signedBy($key));
    }

    public function testPrimaryKeySignsWhenTheBackSignatureDoesNotVerify(): void
    {
        // the primary key binding signature expired after one minute,
        // so verifying it throws
        $key = self::withBinding(self::key(), withBackSignature: true);
        $this->assertCount(1, self::signingSubkeyIds($key));
        $this->assertSame($key->getKeyId(), self::signedBy($key));
    }

    public function testPrimaryKeySignsWhenTheSubkeyHasNoSecret(): void
    {
        $key = OpenPGP::readPrivateKey(self::PLACEHOLDER_SUBKEY);
        $this->assertCount(1, self::signingSubkeyIds($key));
        $this->assertSame(
            self::PLACEHOLDER_PRIMARY_KEY_ID,
            $key->getSigningKeyPacket()->getKeyId(true),
        );
        $this->assertSame($key->getKeyId(), self::signedBy($key));
    }

    public function testCertifyOnlyKeyWithoutUsableSubkeyDoesNotSign(): void
    {
        $key = OpenPGP::readPrivateKey(self::CERTIFY_ONLY);
        $this->expectExceptionMessage("Could not find valid signing key packet.");
        OpenPGP::createLiteralMessage("Hello")->signDetached([$key]);
    }

    private static function key(): PrivateKeyInterface
    {
        return OpenPGP::decryptPrivateKey(
            OpenPGP::generateKey(
                ["selection <selection@example.org>"],
                "password",
                KeyType::Ecc,
                curve: EcAlgorithm::Ed25519,
                time: new \DateTime("-4 hours"),
            )->armor(),
            "password",
        );
    }

    /**
     * Add signing subkeys made at the given times; the key is read again
     * and decrypted, so the secrets of the new subkeys are available.
     */
    private static function withSubkeys(
        PrivateKeyInterface $key,
        array $times,
        int $keyExpiry = 0,
    ): PrivateKeyInterface {
        foreach ($times as $time) {
            $key = $key->addSubkey(
                "password",
                KeyAlgorithm::EdDsaLegacy,
                curve: EcAlgorithm::Ed25519,
                keyExpiry: $keyExpiry,
                forSigning: true,
                time: new \DateTime($time),
            );
        }
        return OpenPGP::decryptPrivateKey($key->armor(), "password");
    }

    /**
     * A signing subkey whose binding signature carries no primary key
     * binding signature, or one that has expired.
     */
    private static function withBinding(
        PrivateKeyInterface $key,
        bool $withBackSignature,
    ): PrivateKeyInterface {
        $time = new \DateTime("-3 hours");
        $primary = $key->getSecretKeyPacket();
        $subkey = SecretSubkey::generate(
            KeyAlgorithm::EdDsaLegacy,
            curve: EcAlgorithm::Ed25519,
            time: $time,
        );
        $signBytes = implode([
            $primary->getSignBytes(),
            $subkey->getSignBytes(),
        ]);
        $subpackets = [KeyFlags::fromFlags(KeyFlag::SignData->value)];
        if ($withBackSignature) {
            $subpackets[] = EmbeddedSignature::fromSignature(
                Signature::createSignature(
                    $subkey,
                    SignatureType::KeyBinding,
                    $signBytes,
                    HashAlgorithm::Sha256,
                    [SignatureExpirationTime::fromTime(60)],
                    $time,
                ),
            );
        }
        return new PrivateKey(
            new PacketList([
                ...$key->getPacketList()->getPackets(),
                $subkey,
                Signature::createSignature(
                    $primary,
                    SignatureType::SubkeyBinding,
                    $signBytes,
                    HashAlgorithm::Sha256,
                    $subpackets,
                    $time,
                ),
            ]),
        );
    }

    private static function signingSubkeyIds(PrivateKeyInterface $key): array
    {
        $keyIds = [];
        foreach ($key->getSubkeys() as $subkey) {
            if ($subkey->isSigningKey()) {
                $keyIds[] = $subkey->getKeyId();
            }
        }
        return $keyIds;
    }

    /**
     * Sign with the key, check that the signature verifies, and return
     * the key Id of the key packet that made it.
     */
    private static function signedBy(PrivateKeyInterface $key): string
    {
        $signature = OpenPGP::createLiteralMessage("Hello")->signDetached([$key]);
        $verification = $signature->verify(
            [$key->toPublic()],
            OpenPGP::createLiteralMessage("Hello")->getLiteralData(),
        )[0];
        self::assertTrue($verification->isVerified());
        return $verification->getKeyId();
    }
}
