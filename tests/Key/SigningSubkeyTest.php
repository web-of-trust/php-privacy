<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for signing with the signing subkey of a key whose
 * primary key may only certify. The keys were made by another
 * implementation: primary key Ed25519 with the key flag C, a signing
 * subkey Ed25519 (S) with its primary key binding signature in the
 * unhashed area, and an encryption subkey Curve25519 (E). The second key
 * is the same with the secret of the primary key removed.
 */
class SigningSubkeyTest extends OpenPGPTestCase
{
    const PRIMARY_KEY_ID = "696687b86be40c3d";
    const SIGNING_SUBKEY_ID = "c90c0f14469281f6";

    const KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEaxmJEBYJKwYBBAHaRw8BAQdAUf7OxCHFECcTvBlU2GYfcl0e//qn7FpixpOM
5ikGuq0AAP9/yxBzUzksWKGy0+wlW2kqqvqqt6nQOpxEsSW3PHROtBDYtCtTaWdu
aW5nIFN1YmtleSA8c2lnbmluZy1zdWJrZXlAZXhhbXBsZS5vcmc+iJMEExYKADsW
IQRs9mMo5hbW61cRQbZpZoe4a+QMPQUCaxmJEAIbAQULCQgHAgIiAgYVCgkICwIE
FgIDAQIeBwIXgAAKCRBpZoe4a+QMPbyPAP9y9PTa500h3zWiW2D4QHiPZ85b+RaH
S3XmL1k/oeHfrgEAkSHk5MQWfX/9M/zPP9nH1UKYy1ITaPTfB43iRxGbUg2cWARr
GYkQFgkrBgEEAdpHDwEBB0DOdOXo5pvXqweSEm31iPbzk7rSkUX0Jub8thLqT3Ux
iAAA/3vda64ufwph2rV0+W78gLkCnQjAxR2vLlw6aV+MoZEJEHKI7wQYFgoAIBYh
BGz2YyjmFtbrVxFBtmlmh7hr5Aw9BQJrGYkQAhsCAIEJEGlmh7hr5Aw9diAEGRYK
AB0WIQSaIWQZTHyw1aJ7rgzJDA8URpKB9gUCaxmJEAAKCRDJDA8URpKB9jM6AP0Y
Z9b3LkVZu2RJ0LJYP8tCBWcwW1Wr5yM/2Jq9CJHYpwD/TlkkZD81f3rQzlHDW7hu
VuMgI585lOuAXCCdK6EGIwBcrwEA03NEbcjJhZBFMrqUC0BbfgKuudQSTFzI0n3P
sM8ffI0BAPFGoV9EYLQKY1UQ4lTK3nJXn/QOTLBKSbODyUbygdQGnF0EaxmJEBIK
KwYBBAGXVQEFAQEHQLiHTzFhHFEtXSUOfrkn943f87EKMo3BhZ+bBLr/dlYTAwEI
BwAA/0tw+sqsljk8pIimJTpCSjdMhg9RI7yHdYB4z1bqzQ/gD/mIeAQYFgoAIBYh
BGz2YyjmFtbrVxFBtmlmh7hr5Aw9BQJrGYkQAhsMAAoJEGlmh7hr5Aw9vOcA/RSX
inKJQ8Ab0A5716RY9V8l4ZIdRH7INSWwh6ZxpoO7AQDNFXs/qWBXa3P1xNPmOWyj
DjU9UaVHmakBb6yXu/ANCA==
=aVCK
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    const STRIPPED_KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

lDsEaxmJEBYJKwYBBAHaRw8BAQdAUf7OxCHFECcTvBlU2GYfcl0e//qn7FpixpOM
5ikGuq3/AGUAR05VAbQrU2lnbmluZyBTdWJrZXkgPHNpZ25pbmctc3Via2V5QGV4
YW1wbGUub3JnPoiTBBMWCgA7FiEEbPZjKOYW1utXEUG2aWaHuGvkDD0FAmsZiRAC
GwEFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQaWaHuGvkDD28jwD/cvT0
2udNId81oltg+EB4j2fOW/kWh0t15i9ZP6Hh364BAJEh5OTEFn1//TP8zz/Zx9VC
mMtSE2j03weN4kcRm1INnFgEaxmJEBYJKwYBBAHaRw8BAQdAznTl6Oab16sHkhJt
9Yj285O60pFF9Cbm/LYS6k91MYgAAP973WuuLn8KYdq1dPlu/IC5Ap0IwMUdry5c
OmlfjKGRCRByiO8EGBYKACAWIQRs9mMo5hbW61cRQbZpZoe4a+QMPQUCaxmJEAIb
AgCBCRBpZoe4a+QMPXYgBBkWCgAdFiEEmiFkGUx8sNWie64MyQwPFEaSgfYFAmsZ
iRAACgkQyQwPFEaSgfYzOgD9GGfW9y5FWbtkSdCyWD/LQgVnMFtVq+cjP9iavQiR
2KcA/05ZJGQ/NX960M5Rw1u4blbjICOfOZTrgFwgnSuhBiMAXK8BANNzRG3IyYWQ
RTK6lAtAW34CrrnUEkxcyNJ9z7DPH3yNAQDxRqFfRGC0CmNVEOJUyt5yV5/0Dkyw
Skmzg8lG8oHUBpxdBGsZiRASCisGAQQBl1UBBQEBB0C4h08xYRxRLV0lDn65J/eN
3/OxCjKNwYWfmwS6/3ZWEwMBCAcAAP9LcPrKrJY5PKSIpiU6Qko3TIYPUSO8h3WA
eM9W6s0P4A/5iHgEGBYKACAWIQRs9mMo5hbW61cRQbZpZoe4a+QMPQUCaxmJEAIb
DAAKCRBpZoe4a+QMPbznAP0Ul4pyiUPAG9AOe9ekWPVfJeGSHUR+yDUlsIemcaaD
uwEAzRV7P6lgV2tz9cTT5jlsow41PVGlR5mpAW+sl7vwDQg=
=vQPm
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    public function testSigningKeyPacketIsTheSubkey(): void
    {
        foreach ([self::KEY, self::STRIPPED_KEY] as $armored) {
            $key = OpenPGP::readPrivateKey($armored);
            $this->assertSame(
                self::SIGNING_SUBKEY_ID,
                $key->getSigningKeyPacket()->getKeyID(true),
            );
            $this->assertSame(
                self::SIGNING_SUBKEY_ID,
                $key->toPublic()->getSigningKeyPacket()->getKeyID(true),
            );
        }
    }

    public function testDetachedSignatureIsMadeWithTheSubkey(): void
    {
        foreach ([self::KEY, self::STRIPPED_KEY] as $armored) {
            $key = OpenPGP::readPrivateKey($armored);
            $message = OpenPGP::createLiteralMessage("Hello");
            $signature = OpenPGP::signDetached($message, [$key]);
            $this->assertSame(
                [self::SIGNING_SUBKEY_ID],
                $signature->getSigningKeyIDs(true),
            );
            $this->assertTrue(
                $signature->verify(
                    [$key->toPublic()],
                    $message->getLiteralData(),
                )[0]->isVerified(),
            );
        }
    }

    public function testCleartextSignatureIsMadeWithTheSubkey(): void
    {
        $key = OpenPGP::readPrivateKey(self::STRIPPED_KEY);
        $signed = OpenPGP::signCleartext("Hello", [$key]);
        $this->assertSame(
            [self::SIGNING_SUBKEY_ID],
            $signed->getSignature()->getSigningKeyIDs(true),
        );
        $this->assertTrue(
            OpenPGP::verify($signed->armor(), [$key->toPublic()])[0]
                ->isVerified(),
        );
    }
}
