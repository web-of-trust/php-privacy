<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\Common\Armor;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\LiteralData;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for a signing subkey whose binding signature carries the
 * embedded primary key binding signature in the unhashed area, as GnuPG
 * writes it. RFC 9580, section 5.2.3.8: a subpacket may be found in either
 * area. The certificate and the signature were made with GnuPG.
 */
class EmbeddedSignatureUnhashedTest extends OpenPGPTestCase
{
    const CERTIFICATE = <<<EOT
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxXoOxYJKwYBBAHaRw8BAQdARZjLRTyrLH/ddyhYEfna8b4t0YZ6F7DdQuXo
aG49DK+0GUNhcm9sIDxjYXJvbEBleGFtcGxlLm9yZz6IkwQTFgoAOxYhBFfEb3Fg
nH2opWEFFRlhPJNmsn5zBQJrFeg7AhsBBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4H
AheAAAoJEBlhPJNmsn5zKfYBAJB8BNqdVrKCTsmEbUZ/QNStyKrm/hjDQx5wVTEZ
ILNhAQDtXmwoifjh99TqrYNqbO5GrO5Af5CVx+QFd3sbdDQPC7gzBGsV6DsWCSsG
AQQB2kcPAQEHQAnzQmJMwClVPx6HMN1t4xROkKocjkcasdWGkTr1k2HeiO8EGBYK
ACAWIQRXxG9xYJx9qKVhBRUZYTyTZrJ+cwUCaxXoOwIbAgCBCRAZYTyTZrJ+c3Yg
BBkWCgAdFiEEn5Qpq5uwV32jMGta6uB6xO1ACukFAmsV6DsACgkQ6uB6xO1ACukR
JgD+PAO4asBNFDtEwWN2DWUBg07D7Oyq5qYJAMbfSff3NLIA/1BYuVdrU4a8LYcc
R92QtQwco18rljzrwQqy0q6LFj8HLP8BAMMgGGgEGTDw3+HP2XGOM3lyM9irlUpu
h3fu0iRYcbFjAQDO2EiSmRS/+zqkpKnBlFw9r1BGoK8TOJM8aRRfkP02BLg4BGsV
6DsSCisGAQQBl1UBBQEBB0Bt2FupF5Ki9RDzZjrnolp8K9CUjdiJNhhWAKNv7DeF
XwMBCAeIeAQYFgoAIBYhBFfEb3FgnH2opWEFFRlhPJNmsn5zBQJrFeg7AhsMAAoJ
EBlhPJNmsn5zNqYA/23DcVBJxPwNe0wzzJ0ZnO+PLJwMW14hS+rrEw90XrXyAQC5
ro30LbWAczjWy5sPFxflvFVOrtKt1mZUjjN2G9u2DQ==
=lrq8
-----END PGP PUBLIC KEY BLOCK-----
EOT;

    const SIGNATURE = <<<EOT
-----BEGIN PGP SIGNATURE-----

iHUEABYKAB0WIQSflCmrm7BXfaMwa1rq4HrE7UAK6QUCaxXoOwAKCRDq4HrE7UAK
6bnlAP0WwiH7kmif7sK5pCGKSzbTtd4Ckf24363rKhQbZG79zAD+Mv1c+8OnplqU
6+xO5qbLwkf6OkTX1YQKeBJCW2EGCw0=
=xNV1
-----END PGP SIGNATURE-----
EOT;

    const TEXT = "Hello World :)";

    public function testSignatureOfTheSubkeyVerifies()
    {
        $certificate = OpenPGP::readPublicKey(self::CERTIFICATE);
        $verifications = OpenPGP::readSignature(self::SIGNATURE)->verify(
            [$certificate],
            new LiteralData(self::TEXT),
        );
        $this->assertTrue($verifications[0]->isVerified());
    }

    public function testChangedEmbeddedSignatureIsRejected()
    {
        $certificate = OpenPGP::readPublicKey(self::CERTIFICATE);
        $embedded = null;
        foreach ($certificate->getSubkeys() as $subkey) {
            $embedded ??= $subkey->getLatestBindingSignature()
                ?->getEmbeddedSignature();
        }
        $this->assertNotNull($embedded);
        $data = $embedded->getData();
        $bytes = Armor::decode(self::CERTIFICATE)->getData();
        $this->assertSame(1, substr_count($bytes, $data));
        $last = strlen($data) - 1;
        $changed = $data;
        $changed[$last] = chr(ord($data[$last]) ^ 1);
        $certificate = OpenPGP::readPublicKey(
            str_replace($data, $changed, $bytes),
            false,
        );
        $verifications = OpenPGP::readSignature(self::SIGNATURE)->verify(
            [$certificate],
            new LiteralData(self::TEXT),
        );
        $this->assertFalse($verifications[0]->isVerified());
    }
}
