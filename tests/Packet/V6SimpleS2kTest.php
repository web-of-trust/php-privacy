<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\GenericS2K;
use OpenPGP\Enum\{
    HashAlgorithm,
    KeyAlgorithm,
    S2kType,
    S2kUsage,
    SymmetricAlgorithm,
};
use OpenPGP\Packet\SecretKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for Simple S2K in a version 6 secret key packet. RFC 9580,
 * section 3.7.2 does not let an implementation generate it, and a version 6
 * key has no older implementation to be compatible with, so it is not
 * decrypted. The packets are made as a faulty implementation could write
 * them.
 */
class V6SimpleS2kTest extends OpenPGPTestCase
{
    const PASSPHRASE = "password";

    /**
     * A secret key encrypted with CFB under the given S2K (RFC 9580,
     * section 5.5.3, S2K usage 254).
     */
    private static function encryptedKey(
        SecretKey $key,
        GenericS2K $s2k,
    ): SecretKey {
        $symmetric = SymmetricAlgorithm::Aes256;
        $iv = random_bytes($symmetric->blockSize());
        $cipher = $symmetric->cipherEngine("cfb");
        $cipher->disablePadding();
        $cipher->setIV($iv);
        $cipher->setKey(
            $s2k->produceKey(self::PASSPHRASE, $symmetric->keySizeInByte())
        );
        $clearText = $key->getKeyMaterial()->toBytes();
        return SecretKey::fromBytes(
            (new SecretKey(
                $key->getPublicKey(),
                $cipher->encrypt($clearText . sha1($clearText, true)),
                null,
                S2kUsage::Cfb,
                $symmetric,
                $s2k,
                null,
                $iv,
            ))->toBytes()
        );
    }

    public function testSimpleS2kIsRejectedForVersion6Only()
    {
        $result = [];
        foreach (
            [
                "v6" => KeyAlgorithm::Ed25519,
                "v4" => KeyAlgorithm::EdDsaLegacy,
            ]
            as $version => $algorithm
        ) {
            $key = SecretKey::generate($algorithm);
            foreach (
                [S2kType::Simple, S2kType::Salted, S2kType::Iterated]
                as $type
            ) {
                $encrypted = self::encryptedKey(
                    $key,
                    new GenericS2K(random_bytes(8), $type, HashAlgorithm::Sha256),
                );
                try {
                    $encrypted->decrypt(self::PASSPHRASE);
                    $result["{$version} {$type->name}"] = true;
                } catch (\RuntimeException) {
                    $result["{$version} {$type->name}"] = false;
                }
            }
        }
        $this->assertSame(
            [
                "v6 Simple" => false,
                "v6 Salted" => true,
                "v6 Iterated" => true,
                "v4 Simple" => true,
                "v4 Salted" => true,
                "v4 Iterated" => true,
            ],
            $result,
        );
    }
}
