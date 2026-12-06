<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\{Config, GenericS2K};
use OpenPGP\Enum\{
    AeadAlgorithm,
    HashAlgorithm,
    KeyAlgorithm,
    PacketTag,
    S2kType,
    S2kUsage,
    SymmetricAlgorithm,
};
use OpenPGP\Packet\{SecretKey, SymmetricKeyEncryptedSessionKey};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for RFC 9580, section 9.5: a secret in a version 6
 * packet is not decrypted with an S2K KDF over MD5, SHA-1 or RIPEMD-160.
 * The packets are made as an older implementation may have written them.
 */
class WeakS2kHashTest extends OpenPGPTestCase
{
    const PASSPHRASE = "password";

    private static function s2k(HashAlgorithm $hash): GenericS2K
    {
        return new GenericS2K(random_bytes(8), S2kType::Iterated, $hash);
    }

    private static function decrypts(callable $fn): bool
    {
        try {
            $fn();
            return true;
        } catch (\RuntimeException) {
            return false;
        }
    }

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

    /**
     * A version 6 SKESK (AEAD) or a version 4 SKESK under the given S2K.
     */
    private static function skesk(int $version, GenericS2K $s2k)
    {
        $symmetric = SymmetricAlgorithm::Aes128;
        $keySize = $symmetric->keySizeInByte();
        $key = $s2k->produceKey(self::PASSPHRASE, $keySize);
        if ($version === 4) {
            return new SymmetricKeyEncryptedSessionKey(4, $s2k, $symmetric);
        }
        $aead = AeadAlgorithm::Ocb;
        $aData = implode([
            chr(0xc0 | PacketTag::SymmetricKeyEncryptedSessionKey->value),
            chr(6),
            chr($symmetric->value),
            chr($aead->value),
        ]);
        $iv = random_bytes($aead->ivLength());
        $encrypted = $aead
            ->cipherEngine(
                hash_hkdf(Config::HKDF_ALGO, $key, $keySize, $aData),
                $symmetric,
            )
            ->encrypt(random_bytes($keySize), $iv, $aData);
        return new SymmetricKeyEncryptedSessionKey(
            6,
            $s2k,
            $symmetric,
            $aead,
            $iv,
            $encrypted,
        );
    }

    public function testSecretKey()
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
            $this->assertSame((int) substr($version, 1), $key->getVersion());
            foreach ([HashAlgorithm::Sha1, HashAlgorithm::Sha256] as $hash) {
                $encrypted = self::encryptedKey($key, self::s2k($hash));
                $result["{$version} {$hash->name}"] = self::decrypts(
                    static fn() => $encrypted->decrypt(self::PASSPHRASE)
                );
            }
        }
        $this->assertSame(
            [
                "v6 Sha1" => false,
                "v6 Sha256" => true,
                "v4 Sha1" => true,
                "v4 Sha256" => true,
            ],
            $result,
        );
    }

    public function testSymmetricKeyEncryptedSessionKey()
    {
        $result = [];
        foreach ([6, 4] as $version) {
            foreach ([HashAlgorithm::Sha1, HashAlgorithm::Sha256] as $hash) {
                $skesk = SymmetricKeyEncryptedSessionKey::fromBytes(
                    self::skesk($version, self::s2k($hash))->toBytes()
                );
                $result["v{$version} {$hash->name}"] = self::decrypts(
                    static fn() => $skesk->decrypt(self::PASSPHRASE)
                );
            }
        }
        $this->assertSame(
            [
                "v6 Sha1" => false,
                "v6 Sha256" => true,
                "v4 Sha1" => true,
                "v4 Sha256" => true,
            ],
            $result,
        );
    }
}
