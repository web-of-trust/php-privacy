<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{EcAlgorithm, KeyType};
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{PacketList, PublicKeyEncryptedSessionKey};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a hidden recipient (RFC 9580, section 5.1.8: a key
 * ID of zeros; section 5.1.2: an anonymous v6 recipient). Each decryption
 * key of the right algorithm is tried. The v4 message and its key were made
 * with GnuPG (--hidden-recipient), which needs no passphrase for this key.
 */
class HiddenRecipientTest extends OpenPGPTestCase
{
    const KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEaxXoOxYJKwYBBAHaRw8BAQdARZjLRTyrLH/ddyhYEfna8b4t0YZ6F7DdQuXo
aG49DK8AAPwKh+TZxcRNnauOeWCmSND+PdeSjeSSziRnGevC03vwxhRXtBlDYXJv
bCA8Y2Fyb2xAZXhhbXBsZS5vcmc+iJMEExYKADsWIQRXxG9xYJx9qKVhBRUZYTyT
ZrJ+cwUCaxXoOwIbAQULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAZYTyT
ZrJ+cyn2AQCQfATanVaygk7JhG1Gf0DUrciq5v4Yw0MecFUxGSCzYQEA7V5sKIn4
4ffU6q2DamzuRqzuQH+QlcfkBXd7G3Q0DwucWARrFeg7FgkrBgEEAdpHDwEBB0AJ
80JiTMApVT8ehzDdbeMUTpCqHI5HGrHVhpE69ZNh3gABAK1Z3jLwRZpBCM9c8nFb
KehW1jKCavJQle//wp8q7yLGEZqI7wQYFgoAIBYhBFfEb3FgnH2opWEFFRlhPJNm
sn5zBQJrFeg7AhsCAIEJEBlhPJNmsn5zdiAEGRYKAB0WIQSflCmrm7BXfaMwa1rq
4HrE7UAK6QUCaxXoOwAKCRDq4HrE7UAK6REmAP48A7hqwE0UO0TBY3YNZQGDTsPs
7KrmpgkAxt9J9/c0sgD/UFi5V2tThrwthxxH3ZC1DByjXyuWPOvBCrLSrosWPwcs
/wEAwyAYaAQZMPDf4c/ZcY4zeXIz2KuVSm6Hd+7SJFhxsWMBAM7YSJKZFL/7OqSk
qcGUXD2vUEagrxM4kzxpFF+Q/TYEnF0EaxXoOxIKKwYBBAGXVQEFAQEHQG3YW6kX
kqL1EPNmOueiWnwr0JSN2Ik2GFYAo2/sN4VfAwEIBwAA/1WfAwhOaY63YPPzMcL+
bPl5ieGNFh0dwHiOrCtgyLFwETyIeAQYFgoAIBYhBFfEb3FgnH2opWEFFRlhPJNm
sn5zBQJrFeg7AhsMAAoJEBlhPJNmsn5zNqYA/23DcVBJxPwNe0wzzJ0ZnO+PLJwM
W14hS+rrEw90XrXyAQC5ro30LbWAczjWy5sPFxflvFVOrtKt1mZUjjN2G9u2DQ==
=07wP
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    const MESSAGE = <<<EOT
-----BEGIN PGP MESSAGE-----

hF4DAAAAAAAAAAASAQdAZwDLhuglncgssYOPX/l0QAJ215eI4slDn5KgtZCI/l0w
iFmCHuqoN6umVtmmhI5BVW/YwOlg27bChT8P3z5inLasj84TO2zZ9lDemWoWzQoO
1FEBCQIQycQiZywy+ZYWQ73fK/C4SruSLy15CJ7vXg7NGnjrUwgD6lNGgPeW0eTr
g/ePAN2Qm78fEWsYFq/Bm53o7jwsX1TXn2OAf50mEwCJBjo=
=2Gh4
-----END PGP MESSAGE-----
EOT;

    public function testKeyIdOfZerosIsTriedWithEachKey()
    {
        $other = OpenPGP::generateKey(
            ["Other <other@example.org>"],
            "password",
            KeyType::Ecc,
            curve: EcAlgorithm::Ed25519,
        )->decrypt("password");
        $key = OpenPGP::readPrivateKey(self::KEY);
        $this->assertSame(
            "Hello hidden",
            OpenPGP::decryptMessage(self::MESSAGE, [$other, $key])
                ->getLiteralData()
                ->getData(),
        );
        // Only the other key: no session key.
        $this->expectException(\RuntimeException::class);
        OpenPGP::decryptMessage(self::MESSAGE, [$other]);
    }

    public function testAnonymousVersion6RecipientIsRead()
    {
        Config::presetRFC9580();
        try {
            $key = OpenPGP::generateKey(
                ["Alice <alice@example.org>"],
                "password",
                KeyType::Curve25519,
            )->decrypt("password");
            $message = OpenPGP::encrypt(
                OpenPGP::createLiteralMessage("Hello anonymous"),
                [$key->toPublic()],
            );
        } finally {
            Config::presetRFC4880();
        }
        $packets = [];
        foreach ($message->getPacketList() as $packet) {
            if ($packet instanceof PublicKeyEncryptedSessionKey) {
                $bytes = $packet->toBytes();
                $this->assertSame(6, ord($bytes[0]));
                // Length 0: no key version and no fingerprint follow.
                $anonymous = $bytes[0] . "\x00" . substr($bytes, 2 + ord($bytes[1]));
                $packet = PublicKeyEncryptedSessionKey::fromBytes($anonymous);
                $this->assertSame(0, $packet->getKeyVersion());
                $this->assertSame($anonymous, $packet->toBytes());
            }
            $packets[] = $packet;
        }
        $this->assertSame(
            "Hello anonymous",
            OpenPGP::decrypt(
                new EncryptedMessage(new PacketList($packets)),
                [$key],
            )->getLiteralData()->getData(),
        );
    }
}
