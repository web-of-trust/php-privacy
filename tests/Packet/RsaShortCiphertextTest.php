<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Packet\Key\RSASessionKeyCryptor;
use OpenPGP\Tests\OpenPGPTestCase;
use phpseclib3\Crypt\RSA;
use phpseclib3\Math\BigInteger;

/**
 * Testcase class for an RSA encrypted session key whose MPI is shorter
 * than the modulus.
 */
class RsaShortCiphertextTest extends OpenPGPTestCase
{
    public function testCiphertextWithLeadingZeroOctetDecrypts(): void
    {
        $privateKey = RSA::createKey(2048);
        $publicKey = $privateKey
            ->getPublicKey()
            ->withPadding(RSA::ENCRYPTION_PKCS1);
        $block = "\x09" . str_repeat("\x41", 32) . "\x08\x20";
        // About one ciphertext in 256 starts with a zero octet. One that
        // starts with two of them (about one in 65536) is passed over, so
        // that the MPI is exactly one octet shorter than the modulus.
        do {
            $encrypted = $publicKey->encrypt($block);
        } while ($encrypted[0] !== "\x00" || $encrypted[1] === "\x00");
        $cryptor = new RSASessionKeyCryptor(new BigInteger($encrypted, 256));
        $this->assertSame(255, strlen($cryptor->getEncrypted()->toBytes()));

        $decrypt = new \ReflectionMethod($cryptor, "decrypt");
        $this->assertSame($block, $decrypt->invoke($cryptor, $privateKey));

        // The ciphertext that reaches RSA has the length of the modulus,
        // which the PHP engine of phpseclib requires when the openssl
        // extension is not loaded.
        $ciphertext = new \ReflectionMethod($cryptor, "ciphertext");
        RSA::forceEngine("PHP");
        try {
            $this->assertSame(
                $block,
                $privateKey
                    ->withPadding(RSA::ENCRYPTION_PKCS1)
                    ->decrypt($ciphertext->invoke($cryptor, $privateKey)),
            );
        } finally {
            RSA::forceEngine();
        }
    }
}
