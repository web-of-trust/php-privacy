<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\LiteralData;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for RFC 9580, section 12.5: "An implementation MUST NOT
 * sign or verify using DSA keys." Config::setAllowDsa(true) allows it.
 */
class DsaSignatureTest extends OpenPGPTestCase
{
    public function testDsaKeysDoNotSignOrVerify()
    {
        // The material is taken while DSA is allowed, so that the key and
        // its self-signatures can be read.
        $this->allowDsa();
        $material = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/DsaPrivateKey.asc")
        )->decrypt("password")->getKeyPacket()->getKeyMaterial();
        $public = $material->getPublicMaterial();
        $signature = $material->sign(HashAlgorithm::Sha256, "message");
        $this->assertTrue(
            $public->verify(HashAlgorithm::Sha256, "message", $signature)
        );

        Config::setAllowDsa(false);
        $this->assertFalse(
            $public->verify(HashAlgorithm::Sha256, "message", $signature)
        );
        $this->expectException(\RuntimeException::class);
        $material->sign(HashAlgorithm::Sha256, "message");
    }

    public function testDsaSignatureIsNotVerified()
    {
        // The detached signature of SignatureTest.
        $signature = OpenPGP::readSignature(<<<EOT
-----BEGIN PGP SIGNATURE-----

iHUEAREIAB0WIQQ+V5E9X2zL25Ai997jsR1kIkigkgUCZG2CrQAKCRDjsR1kIkig
kneoAP489LyfdbNVnioC3zxMZp9x8oZ7JJrgcPnG1w9aWPwG5wD6A+OitTJwZZ9q
Y3EO7nnFH11dL7kVBegzI7sgpUCU3tM=
=m+3P
-----END PGP SIGNATURE-----
EOT);
        $verify = static fn() => $signature->verify(
            [OpenPGP::readPublicKey(
                file_get_contents("tests/Data/DsaPublicKey.asc")
            )],
            LiteralData::fromText("Hello PHP PG")
        )[0]->isVerified();

        $this->assertFalse($verify());
        $this->allowDsa();
        $this->assertTrue($verify());
    }

    public function testMessagesNameTheSetting()
    {
        $verification = OpenPGP::readSignature(<<<EOT
-----BEGIN PGP SIGNATURE-----

iHUEAREIAB0WIQQ+V5E9X2zL25Ai997jsR1kIkigkgUCZG2CrQAKCRDjsR1kIkig
kneoAP489LyfdbNVnioC3zxMZp9x8oZ7JJrgcPnG1w9aWPwG5wD6A+OitTJwZZ9q
Y3EO7nnFH11dL7kVBegzI7sgpUCU3tM=
=m+3P
-----END PGP SIGNATURE-----
EOT)->verify(
            [OpenPGP::readPublicKey(
                file_get_contents("tests/Data/DsaPublicKey.asc")
            )],
            LiteralData::fromText("Hello PHP PG")
        )[0];
        $this->assertFalse($verification->isVerified());
        $this->assertStringContainsString(
            "Config::setAllowDsa()",
            $verification->getVerificationError()
        );

        $this->allowDsa();
        $material = OpenPGP::readPrivateKey(
            file_get_contents("tests/Data/DsaPrivateKey.asc")
        )->decrypt("password")->getKeyPacket()->getKeyMaterial();
        Config::setAllowDsa(false);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Config::setAllowDsa()");
        $material->sign(HashAlgorithm::Sha256, "message");
    }
}
