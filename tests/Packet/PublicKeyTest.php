<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Packet\PublicKey;
use OpenPGP\Packet\PublicSubkey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for public key packet.
 */
class PublicKeyTest extends OpenPGPTestCase
{
    public function testRsaPublicKey()
    {
        $data = <<<EOT
BGRUrD4BCACe8iv48dGvqnbOuPv1DnnrasH/NZ5bbpGHW0gSOXb4p2d7VcfA6hfoyq1yEuZ2VDzJ
WpkhVnKMF1Ytj7d8mtnGsTQ6NfGrV9jRhGIxAYIgiDjzuhIejzMrTR/RAh9aARPTuEayRXoShTEg
cQfZxIQKwwU5hE4PDZFhq0h/T83eImWidUZwt3zw6jWq29nDtmtR96x+xznG0utZrHsbkxNtuLpX
YlrMl9Lcz9vbntpK45aq35P3cfg5UEjCLj1TAq6LPFnfiwbQcNkbsTRsxPqWpX4J6v5ZabJIFGyd
K14eiohYTbp7Uvr/e3yRhTirWYz4KnJwuFOsemuSjSAGi3C5ABEBAAE=
EOT;
        $publicKey = PublicKey::fromBytes(base64_decode($data));
        $this->assertSame(
            "fc5004df9473277107eaa605184d0dc4f5c532b2",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame("184d0dc4f5c532b2", $publicKey->getKeyId(true));
        $this->assertSame(4, $publicKey->getVersion());
    }

    public function testRsaPublicSubkey()
    {
        $data = <<<EOT
BGRUrD4BCACyRTYWSBsXFtxLOmSp3RvaW13GRh8HJ4p7adVqJpDBsvo8iInDgBt542/aoWDGIESA
MHBMlyq+QLfPuvPg187E0nsi1fh+P6sJ+gjNjSibyDdsBjHW6ZDksoB7lO5NhSCnzo63kMlP7QBH
hvOWaZSUHG3JqCsdElDSHkMrHpVzpyco+bTs7XK/E1iS0kC32yE7ShV/rltvl8hUKZF1npG3ytka
fegaEYESkM32/vygrCOWNC1Tea7kWe1A0+/ZYbgPh3blorNGICkUqiKfST9Xq26Lb67Kc38Gxjij
X9LAnOoxEyCjmCv/+ajNIDvMSQOtnTCapLpRrhLlzjvIDtOnABEBAAE=
EOT;
        $publicSubkey = PublicSubkey::fromBytes(base64_decode($data));
        $this->assertSame(
            "42badbbe0f2acabacd6cac7c4be1b3a621ef906f",
            $publicSubkey->getFingerprint(true)
        );
        $this->assertSame("4be1b3a621ef906f", $publicSubkey->getKeyId(true));
        $this->assertSame(4, $publicSubkey->getVersion());
    }

    public function testEcdsaP384PublicKey()
    {
        $data = <<<EOT
BGRYd7UTBSuBBAAiAwME3Z/lmJrDGnYHvT7xe5ei8xFfsCsrH+6AjmSftcJEYCCTy4CupXlvp5wb
FLQ2klduC2c09LzjULVFn4uQKdMacYb7X0UjI2q6MLGP1fpmg7mq4F8myVJx6lkvpHK44xDh
EOT;
        $publicKey = PublicKey::fromBytes(base64_decode($data));
        $this->assertSame(
            "05c085492d14f90976e7c2b6b202d9e2eada440c",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame("b202d9e2eada440c", $publicKey->getKeyId(true));
        $this->assertSame(4, $publicKey->getVersion());
    }

    public function testEcdhP384PublicSubkey()
    {
        $data = <<<EOT
BGRYd7USBSuBBAAiAwMEEWHAaBdPHihwch9e3b4VqOB89WeHI6fGWDLpKj6bJ/ME1VbDPhf0DN0N
c1s1wntRUFb9OjS06I8YQVBIPdyegmsMZj9J/fa0qFkd2r3siXb2x3zGqsxe1lvrYDVj9gDYAwEJ
CQ==
EOT;
        $publicSubkey = PublicSubkey::fromBytes(base64_decode($data));
        $this->assertSame(
            "7d5bfac8919d26290b28ec56c0b7b9c6bf5824b6",
            $publicSubkey->getFingerprint(true)
        );
        $this->assertSame("c0b7b9c6bf5824b6", $publicSubkey->getKeyId(true));
        $this->assertSame(4, $publicSubkey->getVersion());
    }

    public function testEcdsaBrainpoolP256PublicKey()
    {
        $data = <<<EOT
BGRYXMETCSskAwMCCAEBBwIDBHKh5xdXoTfino6vulZBw4fl5lMtKgzXIeG9zhJuBInpE7gOlxes
07/JY2b9aIUph0fAku1xE+ljP5I/5pI5qrQ=
EOT;
        $publicKey = PublicKey::fromBytes(base64_decode($data));
        $this->assertSame(
            "06fee3085d46dc007c0ec2f01cbcd043db44c5d6",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame("1cbcd043db44c5d6", $publicKey->getKeyId(true));
        $this->assertSame(4, $publicKey->getVersion());
    }

    public function testEcdhBrainpoolP256PublicSubkey()
    {
        $data = <<<EOT
BGRYXMESCSskAwMCCAEBBwIDBINvienMnFyJJCblEBJ2J9sBZ/hCAHGLbgDZPCC+mTLqDJJx47Sr
B3ZgWmrx1NRoT2pQfD2qqYo8jQJK8XlgyqIDAQgH
EOT;
        $publicSubkey = PublicSubkey::fromBytes(base64_decode($data));
        $this->assertSame(
            "457b5979545fba09be179db808a55bdb1d673d5d",
            $publicSubkey->getFingerprint(true)
        );
        $this->assertSame("08a55bdb1d673d5d", $publicSubkey->getKeyId(true));
        $this->assertSame(4, $publicSubkey->getVersion());
    }

    public function testEddsaCurve25519PublicKey()
    {
        $data = <<<EOT
BGRYXQUWCSsGAQQB2kcPAQEHQLvR0VoiVSt3+xzxSSQrR7/yrMzQG8OXueMhIkQb0UPM
EOT;
        $publicKey = PublicKey::fromBytes(base64_decode($data));
        $this->assertSame(
            "1c4116eb2b58cfa196c57ddbbdff135160c56a0b",
            $publicKey->getFingerprint(true)
        );
        $this->assertSame("bdff135160c56a0b", $publicKey->getKeyId(true));
        $this->assertSame(4, $publicKey->getVersion());
    }

    public function testEcdhCurve25519PublicSubkey()
    {
        $data = <<<EOT
BGRYXQUSCisGAQQBl1UBBQEBB0BCbUFNqFZKpFLBB339cZrp7udovohvVMiG7qP9+ij6AQMBCAc=
EOT;
        $publicSubkey = PublicSubkey::fromBytes(base64_decode($data));
        $this->assertSame(
            "8efa53a375fc569aa9ca564a044eac93f0b69ea0",
            $publicSubkey->getFingerprint(true)
        );
        $this->assertSame("044eac93f0b69ea0", $publicSubkey->getKeyId(true));
        $this->assertSame(4, $publicSubkey->getVersion());
    }

    public function testVersion4Ed25519LegacyPublicKey()
    {
        $data = <<<EOT
BFPzXwsWCSsGAQQB2kcPAQEHQD8JiZS92RbtQFMZeTTkqHyAczoSgNYvgBCZLkPuOyQG
EOT;
        $publicKey = PublicKey::fromBytes(base64_decode($data));
        $this->assertSame(4, $publicKey->getVersion());
        $this->assertSame(
            KeyAlgorithm::EdDsaLegacy,
            $publicKey->getKeyAlgorithm()
        );
        $this->assertSame(
            "c959bdbafa32a2f89a153b678cfde12197965a9a",
            $publicKey->getFingerprint(true)
        );
    }

    public function testVersion6PublicKey()
    {
        $data = <<<EOT
BmOHf+MbAAAAIPlNp7tI1gph5WdwamWH0DMZmbudiRoIJC6thFQ9+JWj
EOT;
        $publicKey = PublicKey::fromBytes(base64_decode($data));
        $this->assertSame(6, $publicKey->getVersion());
        $this->assertSame(KeyAlgorithm::Ed25519, $publicKey->getKeyAlgorithm());
        $this->assertSame(
            "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
            $publicKey->getFingerprint(true)
        );

        $data = <<<EOT
BmOHf+MZAAAAIIaTJINn+eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1
EOT;
        $publicSubkey = PublicSubkey::fromBytes(base64_decode($data));
        $this->assertSame(6, $publicSubkey->getVersion());
        $this->assertSame(
            KeyAlgorithm::X25519,
            $publicSubkey->getKeyAlgorithm()
        );
        $this->assertSame(
            "12c83f1e706f6308fe151a417743a1f033790e93e9978488d1db378da9930885",
            $publicSubkey->getFingerprint(true)
        );
    }
}
