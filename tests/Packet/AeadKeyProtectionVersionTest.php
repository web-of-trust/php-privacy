<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\{Config, GenericS2K};
use OpenPGP\Enum\{
    AeadAlgorithm,
    HashAlgorithm,
    KeyAlgorithm,
    S2kType,
    S2kUsage,
    SymmetricAlgorithm,
};
use OpenPGP\Packet\SecretKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for secret keys protected with AEAD (S2K usage 253,
 * RFC 9580, section 5.5.3): the HKDF info carries the version of the key
 * packet, so a version 4 key uses 4 there and a version 6 key uses 6. The
 * packets are made as another implementation writes them.
 */
class AeadKeyProtectionVersionTest extends OpenPGPTestCase
{
    const PASSPHRASE = "password";

    /**
     * The key encrypted with AEAD (OCB, AES-128) under an iterated and
     * salted S2K; the HKDF info names the given version.
     */
    private static function protectedKey(SecretKey $key, int $infoVersion): SecretKey
    {
        $symmetric = SymmetricAlgorithm::Aes128;
        $aead = AeadAlgorithm::Ocb;
        $s2k = new GenericS2K(random_bytes(8), S2kType::Iterated, HashAlgorithm::Sha256);
        $tag = chr(0xc5);
        $kek = hash_hkdf(
            Config::HKDF_ALGO,
            $s2k->produceKey(self::PASSPHRASE, $symmetric->keySizeInByte()),
            $symmetric->keySizeInByte(),
            implode([
                $tag,
                chr($infoVersion),
                chr($symmetric->value),
                chr($aead->value),
            ]),
        );
        $iv = random_bytes($aead->ivLength());
        $encrypted = $aead->cipherEngine($kek, $symmetric)->encrypt(
            $key->getKeyMaterial()->toBytes(),
            $iv,
            $tag . $key->getPublicKey()->toBytes(),
        );
        return SecretKey::fromBytes(
            (new SecretKey(
                $key->getPublicKey(),
                $encrypted,
                null,
                S2kUsage::AeadProtect,
                $symmetric,
                $s2k,
                $aead,
                $iv,
            ))->toBytes()
        );
    }

    private static function unlocks(SecretKey $key, string $passphrase): bool
    {
        try {
            return $key->decrypt($passphrase)->isDecrypted();
        } catch (\RuntimeException) {
            return false;
        }
    }

    public function testInfoCarriesTheVersionOfTheKey()
    {
        $result = [];
        foreach (
            [
                "v4" => KeyAlgorithm::EdDsaLegacy,
                "v6" => KeyAlgorithm::Ed25519,
            ]
            as $name => $algorithm
        ) {
            $key = SecretKey::generate($algorithm);
            $version = $key->getVersion();
            $other = $version === 4 ? 6 : 4;
            $result["{$name}, info {$version}"] = self::unlocks(
                self::protectedKey($key, $version),
                self::PASSPHRASE,
            );
            $result["{$name}, info {$version}, wrong passphrase"] = self::unlocks(
                self::protectedKey($key, $version),
                "wrong",
            );
            $result["{$name}, info {$other}"] = self::unlocks(
                self::protectedKey($key, $other),
                self::PASSPHRASE,
            );
        }
        $this->assertSame(
            [
                "v4, info 4" => true,
                "v4, info 4, wrong passphrase" => false,
                "v4, info 6" => false,
                "v6, info 6" => true,
                "v6, info 6, wrong passphrase" => false,
                "v6, info 4" => false,
            ],
            $result,
        );
    }
}
