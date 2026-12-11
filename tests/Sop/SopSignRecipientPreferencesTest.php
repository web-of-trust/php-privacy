<?php declare(strict_types=1);

namespace OpenPGP\Tests\Sop;

use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\OpenPGP;
use OpenPGP\Packet\Signature;
use PHPUnit\Framework\TestCase;

/**
 * bin/php-privacy-sop encrypt --sign-with hands the certificates of the recipients to
 * the signature, so that its hash follows their preferences (RFC 9580,
 * section 5.2.3.16). Keys from GnuPG 2.4.4: the signer is an RSA key, the
 * recipient prefers SHA384 (setpref AES256 SHA384 Uncompressed).
 */
class SopSignRecipientPreferencesTest extends TestCase
{
    private const SIGNER = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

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
=d2tD
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    private const RECIPIENT_KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEaxmtoRYJKwYBBAHaRw8BAQdAZSufqKGvaG8VcPczFhLEcKjUkmssX5qcZNYy
YjZspZ8AAQD2LRoqFsxC0mXJhSaLSGUO0Y7LqFTLhYs2eeJ0MY+5wQ+9tBVCb2Ig
PGJvYkBleGFtcGxlLm9yZz6IhwQTFgoALwIbAwIXgBYhBChYv+6KehkQ3MuqbFWs
IkY7YtuGBQJrGa2iAgsJAhUJAhYAAh4FAAoJEFWsIkY7YtuGCAAA/0XnaigTBvIZ
6I3iKBH1L9htSeQAtDtsLNEhzNATiq/JAP4txa9Dgf4elfZbHxHlTlqeB2tHu6db
iXugPww0IhbcCJxdBGsZraESCisGAQQBl1UBBQEBB0B9Fr0HvxjhgPU3LZRiLAsh
6RSXwE0OptIz2RDjxym7TwMBCAcAAP9oqf553WuYiaW06ZNwU7pjYCY/nUO8dqu4
Gs+jwVd86BLniHgEGBYKACAWIQQoWL/uinoZENzLqmxVrCJGO2LbhgUCaxmtoQIb
DAAKCRBVrCJGO2LbhuJNAQDUadVJ6fT2vzA279nTb26+wToU4g1kuy1koMD7bYm1
3QD9F3Tu4jPFoDUM5FsZy/pAEQrlYHWQSE3P7obbTnJz+QQ=
=9Xut
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    private const RECIPIENT_CERT = <<<EOT
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxmtoRYJKwYBBAHaRw8BAQdAZSufqKGvaG8VcPczFhLEcKjUkmssX5qcZNYy
YjZspZ+0FUJvYiA8Ym9iQGV4YW1wbGUub3JnPoiHBBMWCgAvAhsDAheAFiEEKFi/
7op6GRDcy6psVawiRjti24YFAmsZraICCwkCFQkCFgACHgUACgkQVawiRjti24YI
AAD/RedqKBMG8hnojeIoEfUv2G1J5AC0O2ws0SHM0BOKr8kA/i3Fr0OB/h6V9lsf
EeVOWp4Ha0e7p1uJe6A/DDQiFtwIuDgEaxmtoRIKKwYBBAGXVQEFAQEHQH0WvQe/
GOGA9TctlGIsCyHpFJfATQ6m0jPZEOPHKbtPAwEIB4h4BBgWCgAgFiEEKFi/7op6
GRDcy6psVawiRjti24YFAmsZraECGwwACgkQVawiRjti24biTQEA1GnVSen09r8w
Nu/Z029uvsE6FOINZLstZKDA+22Jtd0A/Rd07uIzxaA1DORbGcv6QBEK5WB1kEhN
z+6G205yc/kE
=sZXu
-----END PGP PUBLIC KEY BLOCK-----
EOT;

    public function testSignatureHashFollowsTheRecipient(): void
    {
        $signer = tempnam(sys_get_temp_dir(), 'sop');
        $cert = tempnam(sys_get_temp_dir(), 'sop');
        file_put_contents($signer, self::SIGNER);
        file_put_contents($cert, self::RECIPIENT_CERT);
        try {
            $command = [PHP_BINARY, __DIR__ . '/../../bin/php-privacy-sop', 'encrypt', '--sign-with', $signer, $cert];
            $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            fwrite($pipes[0], 'Hello, world!');
            fclose($pipes[0]);
            $encrypted = stream_get_contents($pipes[1]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $this->assertSame(0, proc_close($process));
        } finally {
            unlink($signer);
            unlink($cert);
        }
        $message = OpenPGP::decryptMessage($encrypted, [OpenPGP::readPrivateKey(self::RECIPIENT_KEY)]);
        $hashes = [];
        foreach ($message->getPacketList() as $packet) {
            if ($packet instanceof Signature) {
                $hashes[] = $packet->getHashAlgorithm();
            }
        }
        $this->assertSame([HashAlgorithm::Sha384], $hashes);
    }
}
