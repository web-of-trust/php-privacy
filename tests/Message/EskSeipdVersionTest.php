<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{AeadAlgorithm, KeyType, SymmetricAlgorithm};
use OpenPGP\Message\EncryptedMessage;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\{
    LiteralData,
    PacketList,
    PublicKeyEncryptedSessionKey,
    SymEncryptedIntegrityProtectedData,
    SymmetricKeyEncryptedSessionKey,
};
use OpenPGP\Packet\Key\SessionKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for the versions of the encrypted session key packets
 * and the SEIPD packet (RFC 9580, sections 5.1 and 5.3): a v3 PKESK or a
 * v4 SKESK goes with a v1 SEIPD, a v6 PKESK or a v6 SKESK with a v2 SEIPD.
 */
class EskSeipdVersionTest extends OpenPGPTestCase
{
    const PASSWORD = "password";
    const MESSAGE = "Hello World :)";

    public function testOnlyMatchingVersionsDecrypt()
    {
        $key = OpenPGP::generateKey(
            ["test <test@example.org>"],
            self::PASSWORD,
            KeyType::Ecc,
        )->decrypt(self::PASSWORD);
        $keyPacket = $key->toPublic()->getEncryptionKeyPacket();
        $sessionKey = SessionKey::produceKey(SymmetricAlgorithm::Aes128);
        $literal = new PacketList([new LiteralData(self::MESSAGE)]);
        $seipd = [
            1 => SymEncryptedIntegrityProtectedData::encryptPacketsWithSessionKey(
                $sessionKey,
                $literal,
            ),
            2 => SymEncryptedIntegrityProtectedData::encryptPacketsWithSessionKey(
                $sessionKey,
                $literal,
                AeadAlgorithm::Ocb,
            ),
        ];
        $pkesk = static fn(int $version) => PublicKeyEncryptedSessionKey::encryptSessionKey(
            $keyPacket,
            $sessionKey,
            $version,
        );
        $skesk = [
            4 => SymmetricKeyEncryptedSessionKey::encryptSessionKey(
                self::PASSWORD,
                $sessionKey,
            ),
            6 => SymmetricKeyEncryptedSessionKey::encryptSessionKey(
                self::PASSWORD,
                $sessionKey,
                aead: AeadAlgorithm::Ocb,
            ),
        ];
        $decrypt = static function ($esk, $data, bool $withKey) use ($key) {
            $message = EncryptedMessage::fromBytes(
                (new PacketList([$esk, $data]))->encode()
            );
            try {
                return $withKey
                    ? $message->decrypt([$key])->getLiteralData()->getData()
                    : $message->decrypt([], [self::PASSWORD])
                        ->getLiteralData()->getData();
            } catch (\RuntimeException) {
                return null;
            }
        };
        $result = [
            "PKESKv3 + SEIPDv1" => $decrypt($pkesk(3), $seipd[1], true),
            "PKESKv6 + SEIPDv2" => $decrypt($pkesk(6), $seipd[2], true),
            "SKESKv4 + SEIPDv1" => $decrypt($skesk[4], $seipd[1], false),
            "SKESKv6 + SEIPDv2" => $decrypt($skesk[6], $seipd[2], false),
            "PKESKv3 + SEIPDv2" => $decrypt($pkesk(3), $seipd[2], true),
            "PKESKv6 + SEIPDv1" => $decrypt($pkesk(6), $seipd[1], true),
            "SKESKv4 + SEIPDv2" => $decrypt($skesk[4], $seipd[2], false),
            "SKESKv6 + SEIPDv1" => $decrypt($skesk[6], $seipd[1], false),
        ];
        $this->assertSame(
            [
                "PKESKv3 + SEIPDv1" => self::MESSAGE,
                "PKESKv6 + SEIPDv2" => self::MESSAGE,
                "SKESKv4 + SEIPDv1" => self::MESSAGE,
                "SKESKv6 + SEIPDv2" => self::MESSAGE,
                "PKESKv3 + SEIPDv2" => null,
                "PKESKv6 + SEIPDv1" => null,
                "SKESKv4 + SEIPDv2" => null,
                "SKESKv6 + SEIPDv1" => null,
            ],
            $result,
        );
    }
}
