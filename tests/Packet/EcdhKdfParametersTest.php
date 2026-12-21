<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{
    EcAlgorithm,
    HashAlgorithm,
    KeyAlgorithm,
    SymmetricAlgorithm,
};
use OpenPGP\Packet\Key\{ECDHPublicKeyMaterial, SessionKey};
use OpenPGP\Packet\{
    PacketList,
    PublicKeyEncryptedSessionKey,
    PublicSubkey,
    SecretSubkey,
};
use OpenPGP\Tests\OpenPGPTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Testcase class for the KDF and KEK parameters of ECDH keys.
 */
class EcdhKdfParametersTest extends OpenPGPTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // The keys below are version 4 keys; do not depend on the preset
        // another test may have left behind.
        Config::presetRFC4880();
    }

    /**
     * The public subkey packet of $subkey with other KDF parameters.
     */
    private static function withParameters(
        SecretSubkey $subkey,
        HashAlgorithm $hash,
        SymmetricAlgorithm $kek,
        ?int $version = null,
    ): PublicSubkey {
        $material = $subkey->getPublicKey()->getKeyMaterial();
        return new PublicSubkey(
            $version ?? $subkey->getVersion(),
            $subkey->getCreationTime(),
            KeyAlgorithm::Ecdh,
            ECDHPublicKeyMaterial::fromBytes(
                substr($material->toBytes(), 0, -2) .
                    $hash->value .
                    $kek->value,
            ),
        );
    }

    /**
     * $subkey as a secret subkey packet with other KDF parameters.
     */
    private function secretWithParameters(
        SecretSubkey $subkey,
        HashAlgorithm $hash,
        SymmetricAlgorithm $kek,
    ): SecretSubkey {
        $public = $subkey->getPublicKey()->toBytes();
        $bytes = $subkey->toBytes();
        $this->assertTrue(str_starts_with($bytes, $public));
        $changed = substr($public, 0, -2) . $hash->value . $kek->value;
        return SecretSubkey::fromBytes($changed . substr($bytes, strlen($public)));
    }

    public static function weakParameters(): array
    {
        return [
            "MD5" => [HashAlgorithm::Md5, SymmetricAlgorithm::Aes128],
            "SHA-1" => [HashAlgorithm::Sha1, SymmetricAlgorithm::Aes128],
            "RIPEMD-160" => [HashAlgorithm::Ripemd160, SymmetricAlgorithm::Aes128],
            "SHA-224" => [HashAlgorithm::Sha224, SymmetricAlgorithm::Aes128],
            "TripleDES key wrap" => [HashAlgorithm::Sha256, SymmetricAlgorithm::TripleDes],
            "Twofish key wrap" => [HashAlgorithm::Sha256, SymmetricAlgorithm::Twofish],
        ];
    }

    /**
     * @dataProvider weakParameters
     */
    #[DataProvider('weakParameters')]
    public function testEncryptionToWeakParametersIsRefused(
        HashAlgorithm $hash,
        SymmetricAlgorithm $kek,
    ): void {
        $subkey = SecretSubkey::generate(KeyAlgorithm::Ecdh, curve: EcAlgorithm::Secp256r1);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessageMatches("/^ECDH (KDF hash|key wrap algorithm) /");
        PublicKeyEncryptedSessionKey::encryptSessionKey(
            self::withParameters($subkey, $hash, $kek),
            SessionKey::produceKey(),
        );
    }

    /**
     * @dataProvider weakParameters
     */
    #[DataProvider('weakParameters')]
    public function testDecryptionWithWeakParametersIsRefused(
        HashAlgorithm $hash,
        SymmetricAlgorithm $kek,
    ): void {
        $subkey = SecretSubkey::generate(KeyAlgorithm::Ecdh, curve: EcAlgorithm::Secp256r1);
        $pkesk = PublicKeyEncryptedSessionKey::encryptSessionKey(
            $subkey->getPublicKey(),
            SessionKey::produceKey(),
        );
        $weak = $this->secretWithParameters($subkey, $hash, $kek);
        $packet = PacketList::decode($pkesk->encode())->offsetGet(0);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessageMatches("/^ECDH (KDF hash|key wrap algorithm) /");
        $packet->decrypt($weak);
    }

    public function testAllowedParametersStillWork(): void
    {
        foreach (
            [
                [EcAlgorithm::Secp256r1, HashAlgorithm::Sha256, SymmetricAlgorithm::Aes128],
                [EcAlgorithm::Secp256r1, HashAlgorithm::Sha512, SymmetricAlgorithm::Aes256],
                [EcAlgorithm::BrainpoolP256r1, HashAlgorithm::Sha256, SymmetricAlgorithm::Camellia128],
                [EcAlgorithm::Curve25519, HashAlgorithm::Sha256, SymmetricAlgorithm::Aes128],
            ]
            as [$curve, $hash, $kek]
        ) {
            $generated = SecretSubkey::generate(KeyAlgorithm::Ecdh, curve: $curve);
            $subkey = $this->secretWithParameters($generated, $hash, $kek);
            $sessionKey = SessionKey::produceKey();
            $pkesk = PublicKeyEncryptedSessionKey::encryptSessionKey(
                $subkey->getPublicKey(),
                $sessionKey,
            );
            $decrypted = PacketList::decode($pkesk->encode())
                ->offsetGet(0)
                ->decrypt($subkey);
            $this->assertEquals($sessionKey, $decrypted->getSessionKey());
        }
    }

    public function testVersion6KeyMustUseTheParametersOfItsCurve(): void
    {
        $subkey = SecretSubkey::generate(KeyAlgorithm::Ecdh, curve: EcAlgorithm::Secp256r1);

        $matching = self::withParameters(
            $subkey,
            HashAlgorithm::Sha256,
            SymmetricAlgorithm::Aes128,
            6,
        );
        $this->assertInstanceOf(
            PublicKeyEncryptedSessionKey::class,
            PublicKeyEncryptedSessionKey::encryptSessionKey(
                $matching,
                SessionKey::produceKey(),
            ),
        );

        $other = self::withParameters(
            $subkey,
            HashAlgorithm::Sha512,
            SymmetricAlgorithm::Aes256,
            6,
        );
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(
            "ECDH parameters of a version 6 key must match its curve.",
        );
        PublicKeyEncryptedSessionKey::encryptSessionKey(
            $other,
            SessionKey::produceKey(),
        );
    }
}
