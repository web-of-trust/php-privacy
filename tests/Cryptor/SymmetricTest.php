<?php declare(strict_types=1);

namespace OpenPGP\Tests\Cryptor;

use OpenPGP\Cryptor\Symmetric\Camellia;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for symmetric cipher.
 */
class SymmetricTest extends OpenPGPTestCase
{
    public function testCamelliaCipher()
    {
        $cipher = new Camellia("ecb");
        $cipher->setPreferredEngine("PHP");
        $cipher->disablePadding();

        // 128 bit
        $cipher->setKey(hex2bin("00000000000000000000000000000000"));
        $encrypted = $cipher->encrypt(
            hex2bin("80000000000000000000000000000000")
        );
        $this->assertSame(
            "07923a39eb0a817d1c4d87bdb82d1f1c",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("07923a39eb0a817d1c4d87bdb82d1f1c")
        );
        $this->assertSame(
            "80000000000000000000000000000000",
            bin2hex($decrypted)
        );

        $cipher->setKey(hex2bin("80000000000000000000000000000000"));
        $encrypted = $cipher->encrypt(
            hex2bin("00000000000000000000000000000000")
        );
        $this->assertSame(
            "6c227f749319a3aa7da235a9bba05a2c",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("6c227f749319a3aa7da235a9bba05a2c")
        );
        $this->assertSame(
            "00000000000000000000000000000000",
            bin2hex($decrypted)
        );

        $cipher->setKey(hex2bin("0123456789abcdeffedcba9876543210"));
        $encrypted = $cipher->encrypt(
            hex2bin("0123456789abcdeffedcba9876543210")
        );
        $this->assertSame(
            "67673138549669730857065648eabe43",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("67673138549669730857065648eabe43")
        );
        $this->assertSame(
            "0123456789abcdeffedcba9876543210",
            bin2hex($decrypted)
        );

        // 192 bit
        $cipher->setKey(
            hex2bin("0123456789abcdeffedcba98765432100011223344556677")
        );
        $encrypted = $cipher->encrypt(
            hex2bin("0123456789abcdeffedcba9876543210")
        );
        $this->assertSame(
            "b4993401b3e996f84ee5cee7d79b09b9",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("b4993401b3e996f84ee5cee7d79b09b9")
        );
        $this->assertSame(
            "0123456789abcdeffedcba9876543210",
            bin2hex($decrypted)
        );

        $cipher->setKey(
            hex2bin("000000000000000000000000000000000000000000000000")
        );
        $encrypted = $cipher->encrypt(
            hex2bin("00040000000000000000000000000000")
        );
        $this->assertSame(
            "9bca6c88b928c1b0f57f99866583a9bc",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("9bca6c88b928c1b0f57f99866583a9bc")
        );
        $this->assertSame(
            "00040000000000000000000000000000",
            bin2hex($decrypted)
        );

        $cipher->setKey(
            hex2bin("949494949494949494949494949494949494949494949494")
        );
        $encrypted = $cipher->encrypt(
            hex2bin("636eb22d84b006381235641bcf0308d2")
        );
        $this->assertSame(
            "94949494949494949494949494949494",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("94949494949494949494949494949494")
        );
        $this->assertSame(
            "636eb22d84b006381235641bcf0308d2",
            bin2hex($decrypted)
        );

        // 256 bit
        $cipher->setKey(
            hex2bin(
                "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff"
            )
        );
        $encrypted = $cipher->encrypt(
            hex2bin("0123456789abcdeffedcba9876543210")
        );
        $this->assertSame(
            "9acc237dff16d76c20ef7c919e3a7509",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("9acc237dff16d76c20ef7c919e3a7509")
        );
        $this->assertSame(
            "0123456789abcdeffedcba9876543210",
            bin2hex($decrypted)
        );

        $cipher->setKey(
            hex2bin(
                "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"
            )
        );
        $encrypted = $cipher->encrypt(
            hex2bin("057764fe3a500edbd988c5c3b56cba9a")
        );
        $this->assertSame(
            "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a")
        );
        $this->assertSame(
            "057764fe3a500edbd988c5c3b56cba9a",
            bin2hex($decrypted)
        );

        $cipher->setKey(
            hex2bin(
                "0303030303030303030303030303030303030303030303030303030303030303"
            )
        );
        $encrypted = $cipher->encrypt(
            hex2bin("7968b08aba92193f2295121ef8d75c8a")
        );
        $this->assertSame(
            "03030303030303030303030303030303",
            bin2hex($encrypted)
        );
        $decrypted = $cipher->decrypt(
            hex2bin("03030303030303030303030303030303")
        );
        $this->assertSame(
            "7968b08aba92193f2295121ef8d75c8a",
            bin2hex($decrypted)
        );
    }
}
