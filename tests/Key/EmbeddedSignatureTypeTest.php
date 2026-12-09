<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Packet\LiteralData;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the type of the embedded signature in the binding
 * signature of a signing subkey. RFC 9580, section 5.2.1.8 and 5.2.3.34:
 * it is a primary key binding signature (type ID 0x19). A signature of the
 * subkey of another type over the same octets does not bind the subkey.
 * The three certificates carry the same keys and differ only in the type
 * of the embedded signature.
 */
class EmbeddedSignatureTypeTest extends OpenPGPTestCase
{
    const KEY_BINDING = <<<EOT
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: PHP Privacy v2

xjMEaxXxDhYJKwYBBAHaRw8BAQdAymLTQs7wn5bhTwDKPr3O+J3UqSy2s/xXGJADetm6kqzNGVBy
b2JlIDxwcm9iZUBleGFtcGxlLm9yZz7CwBEEEBYKAIMFAmsV8Q8WIQQq+WT60LG+PJmdP53K/6//
GhTwCAkQyv+v/xoU8AgCGwMDCwkHBCICAwEFFQgMCg4FFgABAgMCHgsCGQE9FAAAAAAAFAAgc2Fs
dEBwaHAtb3BlbnBncC5vcmfV0g+QXaD2BPsmR0sqXSkZAxuLQrVe0Pu3uAKhhPEjPAAAO4cBANLE
tlzQ7EVvL0YpnbMN6zDSENLIcugT+fw0SqVZWpHiAQDy++2UE+Btty2TM/RFKySQQIddEZoshwpr
0YbNdLFOCM4zBGsV8Q8WCSsGAQQB2kcPAQEHQPIGBnfb74uzV3XineZJPat1lIgrDPiWXUQdlcWn
w1jjwsCrBBgWCgEdBQJrFfEPFiEEKvlk+tCxvjyZnT+dyv+v/xoU8AgJEMr/r/8aFPAIAhsCtCAE
GRYKAGUFAmsV8Q8WIQSssRAWpgoZubIzQkXJKb60Yjsr9gkQySm+tGI7K/Y9FAAAAAAAFAAgc2Fs
dEBwaHAtb3BlbnBncC5vcmcTl6TgywLfONkgGO++bAKpIy/+UtINkr6TAtlAInUfEgAAUg0A/1NV
JqgspcFkO32BZLqGqtbg5Mh4xLaGb4zL8KsoWaOsAP0d00MvdAqDp3rtKBUtk9GwaWEDGQOF7Xw4
5Q8BLUOEAz0UAAAAAAAUACBzYWx0QHBocC1vcGVucGdwLm9yZ/MmJE03i0BtCsQjcqUrU1B3bwR+
tOPJ5xKOgJHYQMRlAAAOJwD/Zxqqs9cFLpWBWnhMopRn7cjuk+T4ON93uR8dySzA+lsA/RoBfDTm
I9nR/5XV0ZP11fcxSLpTX5kQ768WeQcmvEYDzjgEaxXxDxIKKwYBBAGXVQEFAQEHQJJLpMhO9rsN
j9PLSqbJSMzGm4jYUUCnVRAzhgoQX31vAwEIB8K2BBgWCgBoBQJrFfEPFiEEKvlk+tCxvjyZnT+d
yv+v/xoU8AgJEMr/r/8aFPAIAhsMPRQAAAAAABQAIHNhbHRAcGhwLW9wZW5wZ3Aub3JnclQ8ajLT
ZA0zptHR5RWoexOM+TwAL1VDITU1y9G72gYAAPWPAP4x40/hPWTMR2Iz696ip+wxP+JZpJxQz79D
GjHAA5O5vgD/XD8lWVZ9we+p5sINyCVGgVHKlxHDRtYLkV8+XvwjWgc=
-----END PGP PUBLIC KEY BLOCK-----
EOT;

    const SUBKEY_BINDING = <<<EOT
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: PHP Privacy v2

xjMEaxXxDhYJKwYBBAHaRw8BAQdAymLTQs7wn5bhTwDKPr3O+J3UqSy2s/xXGJADetm6kqzNGVBy
b2JlIDxwcm9iZUBleGFtcGxlLm9yZz7CwBEEEBYKAIMFAmsV8Q8WIQQq+WT60LG+PJmdP53K/6//
GhTwCAkQyv+v/xoU8AgCGwMDCwkHBCICAwEFFQgMCg4FFgABAgMCHgsCGQE9FAAAAAAAFAAgc2Fs
dEBwaHAtb3BlbnBncC5vcmfV0g+QXaD2BPsmR0sqXSkZAxuLQrVe0Pu3uAKhhPEjPAAAO4cBANLE
tlzQ7EVvL0YpnbMN6zDSENLIcugT+fw0SqVZWpHiAQDy++2UE+Btty2TM/RFKySQQIddEZoshwpr
0YbNdLFOCM4zBGsV8Q8WCSsGAQQB2kcPAQEHQPIGBnfb74uzV3XineZJPat1lIgrDPiWXUQdlcWn
w1jjwsCrBBgWCgEdBQJrFfEPFiEEKvlk+tCxvjyZnT+dyv+v/xoU8AgJEMr/r/8aFPAIAhsCtCAE
GBYKAGUFAmsV8Q8WIQSssRAWpgoZubIzQkXJKb60Yjsr9gkQySm+tGI7K/Y9FAAAAAAAFAAgc2Fs
dEBwaHAtb3BlbnBncC5vcmdoGF5RAVM0egwLsvcVQ6OiuNacNhZJRS9/x7Vapu6EegAA2l8BAJK/
xsOwTQ8vIskp/3gqDNJqwcrVl62DjUITDG0kPUEyAQDIWttOigvGx7SA2wiVs/oveGwFhp10v6Gy
TKcyf3ARAz0UAAAAAAAUACBzYWx0QHBocC1vcGVucGdwLm9yZwGWdUt+01DyZ1MQDurrt91CuKov
NlA4gnI9FJgENEGpAAAU3wEA28ISX+FPvNxIAuz01+UKH9IlrcZYN7zhqGWy9fXwKIsBAJ1IflW1
+o3WdbvDOf7bO6M8bWh0z0u4aP9n7dYdgXcNzjgEaxXxDxIKKwYBBAGXVQEFAQEHQJJLpMhO9rsN
j9PLSqbJSMzGm4jYUUCnVRAzhgoQX31vAwEIB8K2BBgWCgBoBQJrFfEPFiEEKvlk+tCxvjyZnT+d
yv+v/xoU8AgJEMr/r/8aFPAIAhsMPRQAAAAAABQAIHNhbHRAcGhwLW9wZW5wZ3Aub3JnclQ8ajLT
ZA0zptHR5RWoexOM+TwAL1VDITU1y9G72gYAAPWPAP4x40/hPWTMR2Iz696ip+wxP+JZpJxQz79D
GjHAA5O5vgD/XD8lWVZ9we+p5sINyCVGgVHKlxHDRtYLkV8+XvwjWgc=
-----END PGP PUBLIC KEY BLOCK-----
EOT;

    const BINARY = <<<EOT
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: PHP Privacy v2

xjMEaxXxDhYJKwYBBAHaRw8BAQdAymLTQs7wn5bhTwDKPr3O+J3UqSy2s/xXGJADetm6kqzNGVBy
b2JlIDxwcm9iZUBleGFtcGxlLm9yZz7CwBEEEBYKAIMFAmsV8Q8WIQQq+WT60LG+PJmdP53K/6//
GhTwCAkQyv+v/xoU8AgCGwMDCwkHBCICAwEFFQgMCg4FFgABAgMCHgsCGQE9FAAAAAAAFAAgc2Fs
dEBwaHAtb3BlbnBncC5vcmfV0g+QXaD2BPsmR0sqXSkZAxuLQrVe0Pu3uAKhhPEjPAAAO4cBANLE
tlzQ7EVvL0YpnbMN6zDSENLIcugT+fw0SqVZWpHiAQDy++2UE+Btty2TM/RFKySQQIddEZoshwpr
0YbNdLFOCM4zBGsV8Q8WCSsGAQQB2kcPAQEHQPIGBnfb74uzV3XineZJPat1lIgrDPiWXUQdlcWn
w1jjwsCrBBgWCgEdBQJrFfEPFiEEKvlk+tCxvjyZnT+dyv+v/xoU8AgJEMr/r/8aFPAIAhsCtCAE
ABYKAGUFAmsV8Q8WIQSssRAWpgoZubIzQkXJKb60Yjsr9gkQySm+tGI7K/Y9FAAAAAAAFAAgc2Fs
dEBwaHAtb3BlbnBncC5vcmdcu9YcfZlyx01Wma5l0D22yt3LFBgrwR0KFn+8tBr8GQAAA2UA/RIp
9g2csFHL6FCzJEHDSoJTYah5z3sQ3bZXDhEnMkq6AQCeZ4yo4IRRO5wEftcYISM4q2grqwTyEPLt
ogI2RDLnBz0UAAAAAAAUACBzYWx0QHBocC1vcGVucGdwLm9yZ9/TzK+3Pobi1Qno0fjsFo73zJx/
WIUfhXAE33bp608wAAAd8wEAoGRqO/ecnthSbWDxW1+K+3fTNo/wiuNv0adGtrDNnTQBAMVQhg8Y
/UqaGcAJ4nvJIE8FDRWJBhYcLEcyfr+Z96kIzjgEaxXxDxIKKwYBBAGXVQEFAQEHQJJLpMhO9rsN
j9PLSqbJSMzGm4jYUUCnVRAzhgoQX31vAwEIB8K2BBgWCgBoBQJrFfEPFiEEKvlk+tCxvjyZnT+d
yv+v/xoU8AgJEMr/r/8aFPAIAhsMPRQAAAAAABQAIHNhbHRAcGhwLW9wZW5wZ3Aub3JnclQ8ajLT
ZA0zptHR5RWoexOM+TwAL1VDITU1y9G72gYAAPWPAP4x40/hPWTMR2Iz696ip+wxP+JZpJxQz79D
GjHAA5O5vgD/XD8lWVZ9we+p5sINyCVGgVHKlxHDRtYLkV8+XvwjWgc=
-----END PGP PUBLIC KEY BLOCK-----
EOT;

    const SIGNATURE = <<<EOT
-----BEGIN PGP SIGNATURE-----
Version: PHP Privacy v2

wrMEARYKAGUFAmsV8Q8WIQSssRAWpgoZubIzQkXJKb60Yjsr9gkQySm+tGI7K/Y9FAAAAAAAFAAg
c2FsdEBwaHAtb3BlbnBncC5vcmeDaP+hsDlHFC/FfD5HujmgfbKpZXnNpG+rFwUTzwU89wAA7rMB
AIJhifX1vn8UGhurJBzGNRKwW5ZhxGIQBPMQqNl6O4htAP9j/U9VeyrlElXN+CE5Kw1VbcRJ0SCu
MeQrpY/Iq762CA==
-----END PGP SIGNATURE-----
EOT;

    const TEXT = "Hallo Welt\n";

    private static function verifyWith(string $certificate): bool
    {
        $verifications = OpenPGP::readSignature(self::SIGNATURE)->verify(
            [OpenPGP::readPublicKey($certificate)],
            new LiteralData(self::TEXT),
        );
        return $verifications[0]->isVerified();
    }

    public function testPrimaryKeyBindingSignatureBindsTheSubkey()
    {
        $this->assertTrue(self::verifyWith(self::KEY_BINDING));
    }

    public function testSubkeyBindingTypeDoesNotBindTheSubkey()
    {
        $this->assertFalse(self::verifyWith(self::SUBKEY_BINDING));
    }

    public function testBinaryTypeDoesNotBindTheSubkey()
    {
        $this->assertFalse(self::verifyWith(self::BINARY));
    }
}
