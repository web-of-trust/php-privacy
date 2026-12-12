<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for Config::setAllowV3PkeskWithV2Seipd(): php-privacy
 * 2.1.0 to 2.2.14 wrote a version 3 PKESK with a version 2 SEIPD packet.
 * Such a message decrypts only with the setting on (off by default).
 */
class V3PkeskWithV2SeipdTest extends OpenPGPTestCase
{
    const PASSWORD = "password";
    const MESSAGE = "Hello World :)";

    // Key and message as written by php-privacy 2.2.14.
    const PRIVATE_KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----
Version: PHP Privacy v2

xcBHBGscICsTBSuBBAAjBCMEAZ+ke3V4Pdgi2uv7uEPb8ULuNHFJfMk1W6oWTCjQ/kCm8Gx73eqV
6qyB0UmvsfCCY90X95Jtm/zCLXCC6wZVjxznANEXCF1ZbJ5+h1xef8kzUtIGJu0SAOSwpMqyURFq
F8CnE3w5Li82hwMVM2gi7/wtx226s3851uxjeGo+pJS2Q48y/gkDCClmosX6zR5R4G7rJMf4mtTn
moKPAynl5uf7A/Js5PclN93sri1zAGcOqHIdzuKqBTBkqcu1MdH9GIsEuOkJw3u1247ewK/1NH5m
wivzP3qIZLkeWqMbvgSQKH/qefxukZ+AonBU5HzCSjS859VvVY7NF3Rlc3QgPHRlc3RAZXhhbXBs
ZS5vcmc+wsBVBBATCgCDBQJrHCArFiEEfPFWB4tjMArlnSzVRA0EhnpDwQAJEEQNBIZ6Q8EAAhsD
AwsJBwQiAgMBBRUIDAoOBRYAAQIDAh4LAhkBPRQAAAAAABQAIHNhbHRAcGhwLW9wZW5wZ3Aub3Jn
XF7CPSUNE6mWBShqT3w7K64dC1rhdIFaFeecJ7hqGMAAAF5kAgkBd1LVQr1D/eIQrudRj4CJk4aF
8t23CJZg82ObgPdPRkX3vUBV7Yhh8iEMFLvWFEpKTe/mMBRoEkn/SDStDeW5FwwCCQHompRnzcQR
VnLoeQpnbBQhjO4HDlDKZ0QvKUi9VVDqtM/iVy4Jzd0AGgc6v9//ggHmLFSG9Jc+itx/I/K6aeWQ
ocfATARrHCArEgUrgQQAIwQjBABvXVWDDD9lUyIPhA7zN8jRGBr9iIFcU4Anq7ictkahLkOslMlX
MgDdR6HxCm25PJYFcnkupPitDjTwph3zoUK+EAGfWT+wtDW8QBhhGvPRQuH8Of0IF4Gsq8ddmDZK
ox2hladkiVIGT2oZqDpnzUojL1KZ4rrMc5EaJHsL4jd9ZPs6xQMBCgn+CQMIqP6yf+sGEkvgQjGd
0zBbvYbIxI4qP2ImnimSu7jSh3XrGdlgV2JbD15o57M1Yxdu5xo+zno4lFuVi1VEVxmJuKLsDOJH
fMSZAObsi7BXzNMI7qLYpOXPjFVAj5Zi8uSDJP88wjFo5glyK3KbUQSuLf/CwDoEGBMKAGgFAmsc
ICsWIQR88VYHi2MwCuWdLNVEDQSGekPBAAkQRA0EhnpDwQACGww9FAAAAAAAFAAgc2FsdEBwaHAt
b3BlbnBncC5vcmeT9tp5aqdxDuBK4BwTsM6QVoMdWEc7GMF8/G9X7mNqhAAAbkECCQH1iUpVvd7r
+dHWwjYPBkOQsP5qawDMpcjeBPZhJGvwTjxeMg39XtPghkoKtxDDKW6HP1ybgAwdhmj/QrOEsuv9
vAIJAdyb+4BnSgysk/3KKOmYYmAfQ4wFimoxTq8C7ifzVRKRKms6cpwLTFVjOVRDl55uHlk/r+hJ
MC9jbohTc50esD7y
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    const ENCRYPTED_MESSAGE = <<<EOT
-----BEGIN PGP MESSAGE-----
Version: PHP Privacy v2

wcACA6giz7NoTxiFEgQjBAHEI1A6nfv4RUnK/xZFb0m16/WbYMNVLjmOyRMDjLho0DFnWeE0Y6mp
5Fxa+6bKegzuxFRChHnVbvswKJRD8rV2zABImRt1Q+6p9Y2CnUspD++bP/uOzoRQUv/aYK98cHpX
ewH+psK+5M+fHXeyIUKuzHGnkxO6tg2qPoorSkwXu6PpBTBDaayrTWnH5DJ8QaIIl7GLsZAet7fM
nwESGmOlqkt7OiXDoB+y2uuFBp6YlgFNytjSWgIJAgy2NjSATXo+SWGvsw9axGAR9CERNhhWmtzJ
1OsLFFjQh4Xd+9ECmsyRgLWSTMxi31s5CTOIMAW5TI0a0WwXY4ZzGHWaPyZmBlcFv6LyQQs2xc1d
s1OdCA==
-----END PGP MESSAGE-----
EOT;

    public function testMessageHasV3PkeskAndV2Seipd()
    {
        $packets = array_map(
            static fn($packet) => [$packet::class, $packet->getVersion()],
            OpenPGP::readEncryptedMessage(self::ENCRYPTED_MESSAGE)
                ->getPacketList()
                ->getPackets(),
        );
        $this->assertSame(
            [
                [\OpenPGP\Packet\PublicKeyEncryptedSessionKey::class, 3],
                [\OpenPGP\Packet\SymEncryptedIntegrityProtectedData::class, 2],
            ],
            $packets,
        );
    }

    public function testDecryptWithSettingOn()
    {
        $this->assertFalse(Config::allowV3PkeskWithV2Seipd());
        Config::setAllowV3PkeskWithV2Seipd(true);
        try {
            $message = OpenPGP::decryptMessage(self::ENCRYPTED_MESSAGE, [
                OpenPGP::decryptPrivateKey(self::PRIVATE_KEY, self::PASSWORD),
            ]);
            $this->assertSame(
                self::MESSAGE,
                $message->getLiteralData()->getData(),
            );
        } finally {
            Config::setAllowV3PkeskWithV2Seipd(false);
        }
    }

    public function testDecryptWithSettingOff()
    {
        $this->assertFalse(Config::allowV3PkeskWithV2Seipd());
        $this->expectException(\RuntimeException::class);
        OpenPGP::decryptMessage(self::ENCRYPTED_MESSAGE, [
            OpenPGP::decryptPrivateKey(self::PRIVATE_KEY, self::PASSWORD),
        ]);
    }
}
