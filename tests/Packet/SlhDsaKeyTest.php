<?php declare(strict_types=1);

use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Packet\PublicKey;
use OpenPGP\Packet\SecretKey;
use OpenPGP\Tests\OpenPGPTestCase;

if (extension_loaded('pqcrypto')) {
    /**
     * Testcase class for SLH-DSA public key packet.
     */
    class SlhDsaKeyTest extends OpenPGPTestCase
    {
        public function testSlhDsaShake128sPublicKey()
        {
            $data = <<<EOT
Bmd0hYAgAAAAIEDwzRzYcsydjz8NHpNAFtG8tsnpacux8VtDhep9zYa6
EOT;
            $key = PublicKey::fromBytes(base64_decode($data));
            $this->assertSame(
                "eed4d13fc36c78e48276a93233339c4dd230fd5f6f5c5b82c63d5c0b5e361d92",
                $key->getFingerprint(true)
            );
            $this->assertSame(KeyAlgorithm::SlhDsaShake128s, $key->getKeyAlgorithm());
            $this->assertSame(6, $key->getVersion());
        }

        public function testSlhDsaShake128fPublicKey()
        {
            $data = <<<EOT
Bmd0hYAhAAAAIAD4AX00yR4RHuuMeOg1L1MaBl8qmNLOEXw3wq2VICnV
EOT;
            $key = PublicKey::fromBytes(base64_decode($data));
            $this->assertSame(
                "d54e0307021169f7b88beb2b76e3aad0e114be1a8f982d74dba9ca51d03537f4",
                $key->getFingerprint(true)
            );
            $this->assertSame(KeyAlgorithm::SlhDsaShake128f, $key->getKeyAlgorithm());
            $this->assertSame(6, $key->getVersion());
        }

        public function testSlhDsaShake256sPublicKey()
        {
            $data = <<<EOT
Bmd0hYAiAAAAQCZvpiFm/Nt5byIwwCpCW1T1RqeSEWUwkMvEjzIoQepGEGaUnT26jjwOpYhXsY68
lRFavd9+sDPx0pwcjSW/VBU=
EOT;
            $key = PublicKey::fromBytes(base64_decode($data));
            $this->assertSame(
                "72fff84863aeba67f0d1d7691173247dd427533b9d7ee76011c6f77f2ce9fa7a",
                $key->getFingerprint(true)
            );
            $this->assertSame(KeyAlgorithm::SlhDsaShake256s, $key->getKeyAlgorithm());
            $this->assertSame(6, $key->getVersion());
        }

        public function testSlhDsaShake128sSecretKey()
        {
            $data = <<<EOT
Bmd0hYAgAAAAIEDwzRzYcsydjz8NHpNAFtG8tsnpacux8VtDhep9zYa6AL9MtwBm4YVuaXujzoTM
kfFXb9f5x4NsOprwzFx54PrdQPDNHNhyzJ2PPw0ek0AW0by2yelpy7HxW0OF6n3Nhro=
EOT;
            $key = SecretKey::fromBytes(base64_decode($data));
            $this->assertSame(
                "eed4d13fc36c78e48276a93233339c4dd230fd5f6f5c5b82c63d5c0b5e361d92",
                $key->getFingerprint(true)
            );
            $this->assertSame(KeyAlgorithm::SlhDsaShake128s, $key->getKeyAlgorithm());
            $this->assertSame(6, $key->getVersion());
        }

        public function testSlhDsaShake128fSecretKey()
        {
            $data = <<<EOT
Bmd0hYAhAAAAIAD4AX00yR4RHuuMeOg1L1MaBl8qmNLOEXw3wq2VICnVALlwQK0E4fvnSxD55lGA
jNKSpLjIn6H6lk9lqeS2f6FfAPgBfTTJHhEe64x46DUvUxoGXyqY0s4RfDfCrZUgKdU=
EOT;
            $key = SecretKey::fromBytes(base64_decode($data));
            $this->assertSame(
                "d54e0307021169f7b88beb2b76e3aad0e114be1a8f982d74dba9ca51d03537f4",
                $key->getFingerprint(true)
            );
            $this->assertSame(KeyAlgorithm::SlhDsaShake128f, $key->getKeyAlgorithm());
            $this->assertSame(6, $key->getVersion());
        }

        public function testSlhDsaShake256sSecretKey()
        {
            $data = <<<EOT
Bmd0hYAiAAAAQCZvpiFm/Nt5byIwwCpCW1T1RqeSEWUwkMvEjzIoQepGEGaUnT26jjwOpYhXsY68
lRFavd9+sDPx0pwcjSW/VBUAEVcomZeIAEy444fUzfVN85y3Vy16th5Cf6aNYa9q2Fv/NhK2pmqe
3Ynx3pMDRRmYpl7Q4c0JKNSi6kIChoII0SZvpiFm/Nt5byIwwCpCW1T1RqeSEWUwkMvEjzIoQepG
EGaUnT26jjwOpYhXsY68lRFavd9+sDPx0pwcjSW/VBU=
EOT;
            $key = SecretKey::fromBytes(base64_decode($data));
            $this->assertSame(
                "72fff84863aeba67f0d1d7691173247dd427533b9d7ee76011c6f77f2ce9fa7a",
                $key->getFingerprint(true)
            );
            $this->assertSame(KeyAlgorithm::SlhDsaShake256s, $key->getKeyAlgorithm());
            $this->assertSame(6, $key->getVersion());
        }
    }
}
