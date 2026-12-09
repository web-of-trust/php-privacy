<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a Curve25519 (legacy ECDH) secret key whose scalar,
 * in native order, starts with a zero octet (about one key in 32). The key
 * and the message to it were made by another implementation.
 */
class Curve25519ScalarTest extends OpenPGPTestCase
{
    const KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----
Comment: BC31 F36C 1E0B B896 F86E  31D5 0E36 366B A15D 4B60
Comment: Bernadette <b@example.org>

xYYEaxXcUxYJKwYBBAHaRw8BAQdAm+zmgspxuFgZh2mf599hsLgCEh6+nwK3LQ4N
l4puiWX+CQMIFCeJMgX/nFtgrGHn2e/fuugKe8LI6q17V0aA/HBPBuKGDHOcTBFx
zDyWQ2EvigiQX6i5mKRff/peV5Bm9L/Vw0Q8AykOlZs8acBNvBcHjcKWBB8WCgBI
BYJrFdxTCRAONjZroV1LYBahBLwx82weC7iW+G4x1Q42NmuhXUtgApsBBRUKCQgL
BRYCAwEABAsJCAcJJwkBCQIJAwgBAp4JAAAPQAD9EqG2bV4G0G7rbu231vbvfYYc
kRragdytiDhJxtf1cuIBALFRn4iwG7wpXJJx/JYE7lCnjQRx5oxKXWdYAbVYz/MB
zRpCZXJuYWRldHRlIDxiQGV4YW1wbGUub3JnPsKZBBMWCgBLBYJrFdxTCRAONjZr
oV1LYBahBLwx82weC7iW+G4x1Q42NmuhXUtgApsBBRUKCQgLBRYCAwEABAsJCAcJ
JwkBCQIJAwgBAp4JApkBAAD5jgD+O2u5qmVPknkFygntE1AEtiHxbk/Hn2ntJGAR
h2A204UA+wYirP2ZlaMNbu/Quk3u0P76xGSF0TcW3dP9ZaUp/8oPx4YEaxXcUxYJ
KwYBBAHaRw8BAQdAumxD82G33fzGrt93qtyeAKgkKJlTc+dYshtWlgkf5DH+CQMI
FCeJMgX/nFtgnwEUI35nhWsNDLzBPi1r23yWIE4WCGLW8ZeesfHs1yjw9K39QUmT
5EmoJJwmlUimOvMSjo8CoP6ACB+vW+HhvuwgtOaJ8cLALwQYFgoAoQkQDjY2a6Fd
S2AWoQS8MfNsHgu4lvhuMdUONjZroV1LYAWCaxXcUwKbAnYgBBkWCgAdBYJrFdxT
FiEEmMUEm3sxTIXfQKOZg+UjFfC/4agACgkQg+UjFfC/4ajgeAD+L4d4E8rb/Y3U
6XejQaiORep20JcmhMcHjnIKPFz8WN8A/jM90Sg05lFMBReDPS+TrYamFx5FFvg+
4lFqwwUQTjcEAADofQD9E0cZrI5Oc/wuX86QqyddB7A7aI47aXidr7xX7LvOLe0A
/0tSjLJi+fu1dfHjFRW7FHepv2u30zV+/q+vbELWfmAAx4sEaxXcUxIKKwYBBAGX
VQEFAQEHQE/4SipSFEJ16rF6pkRGJkaDU+6T6M6mRPhKTFagN+tLAwEIB/4JAwgU
J4kyBf+cW2A7Yp1T93rqVCAinhUiNwa95T9mwTj/LiwrKqOW02rnT50lwB+IyfOV
92cZrqamDFVpX5ImzXwsgfed5azO/aG4iiWVnBzewngEGBYKACoJEA42NmuhXUtg
FqEEvDHzbB4LuJb4bjHVDjY2a6FdS2AFgmsV3FMCmwwAAM57AQDmUUtx3dxp7cwg
YR2z/yzbM6q6QBXaPeHhtyt/mcy+YAD+O18CvTh7rkY70eKuhHxc3erA/1ElLecc
3aGOh9GuvAs=
=xOV4
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    const MESSAGE = <<<EOT
-----BEGIN PGP MESSAGE-----
Comment: Session key: 9:D2C346F6538959DBF3B46B4C960447DA7ECFA50436123172C9C54708513A4062
Comment: (inserted by the test suite)

wWwGFQTZ8WiQjKjlwxXzq/951RpvjIG6KxIBB0BJTfG2ivngMAghYOFvjPFku9d7
babS8KnNCGkWjdZRQDADCMl/SxwLiszhCrgwK1fqX/cByA8z4f9nIr9Rcq5bYIWd
1Zl3WCDp47awBA/uwabSWgIJAQMzfbH8bOqRJ/rNtXGH5ZU7pOO+Oh9fHqZiaz6F
P6aUOXMeavqXm1z0Mx3kvKG1P2J7CqJgBBJACWKIqrMpD8KbpYyc/SNxq+iWa80f
s7TBvP4rtTmcRw==
=8KPQ
-----END PGP MESSAGE-----
EOT;

    public function testScalarWithLeadingZeroOctetDecrypts()
    {
        $key = OpenPGP::readPrivateKey(self::KEY)->decrypt("password");
        $d = $key->getSubkeys()[1]->getKeyPacket()->getKeyMaterial()->getD();
        $scalar = strrev(str_pad($d->toBytes(), 32, "\x00", STR_PAD_LEFT));
        $this->assertSame("\x00", $scalar[0]);

        $this->assertSame(
            "Hello World :)",
            OpenPGP::decryptMessage(self::MESSAGE, [$key])->getLiteralData()->getData(),
        );

        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            [$key->toPublic()],
        );
        $this->assertSame(
            "Hello",
            OpenPGP::decrypt($message, [$key])->getLiteralData()->getData(),
        );
    }
}
