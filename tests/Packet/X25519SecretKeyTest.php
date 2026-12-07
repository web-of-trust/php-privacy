<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for an X25519 secret key whose first octet is zero (about
 * one key in 32 where the secret key is stored clamped, as Sequoia does). The keys and the
 * messages to them were made by another implementation (Sequoia, version 6
 * keys). The second key is one without a zero octet.
 */
class X25519SecretKeyTest extends OpenPGPTestCase
{
    const KEY_ZERO = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----
Comment: 915D 2251 DCEE B29C 4714 AB05 D9AB 2F28  8D93 E216 8496 CF31 C732 721F 19B8 6931
Comment: <probe47@example.org>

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
=HoSG
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    const MESSAGE_ZERO = <<<EOT
-----BEGIN PGP MESSAGE-----

wW0GIQb7Kd5y4/JgztQRqUa5TEtq9K/Jr0PLoKST2ANWHHFONhmjx0DGinIXgVaF
fpZmJVEvjQnD/wnbZmkU3C3l1RffVigzUMt/ayGclA+nVN8NK7DoskHQeYHtv8be
3xDDqFfcXBcv76q5Fr5w0lwCCQIGoUmysj0DbrrgQh9chvwEvNRLEjFr8KtqBZJC
b3cCfBAcqTPzDNe6nee9xe4OL/7tdCT0WXS+29NyvcO3j/WUKbbsVuBot8FhZTM6
VFxelKhxx8zYlCUHlw==
-----END PGP MESSAGE-----
EOT;

    const KEY = <<<EOT
-----BEGIN PGP PRIVATE KEY BLOCK-----
Comment: 3C26 4D10 3FAD 7813 26DF 98BC 4A1A 675B  017A 8C39 C17B 1D1A 3E7A 5409 6A71 D922
Comment: <probe1@example.org>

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
=2dPM
-----END PGP PRIVATE KEY BLOCK-----
EOT;

    const MESSAGE = <<<EOT
-----BEGIN PGP MESSAGE-----

wW0GIQZsJzK8mw7K9VNunqoSqpyl0IXf8xJj4GNpCIkfZJHXvRnew3ODoyi2iEcI
g3k2bxx1x29dUUPp/ERgRT/48YVFXyiIzJBUKIBkYuxPf+Ny5Y1zNNWfQm6TsewG
aHDdN8YmZQTPsL5rAwmc0lwCCQIGcA/FInpJZS9vBT45rOh7i9uCdZ7JDvW50X+f
mmSl/vxWke7XXWNaLNg9KqLsjSA/k66uARMd9/rtYfInI5bw/7W9eBB2FTOF/Ft6
9iv1eciqRJdLYaNFyw==
-----END PGP MESSAGE-----
EOT;

    const TEXT = "Hallo X25519\n";

    public function testSecretKeyWithLeadingZeroOctetDecrypts()
    {
        $key = OpenPGP::readPrivateKey(self::KEY_ZERO);
        $secret = $key->getSubkeys()[0]->getKeyPacket()->getKeyMaterial()->toBytes();
        $this->assertSame("\x00", $secret[0]);

        $this->assertSame(
            self::TEXT,
            OpenPGP::decryptMessage(self::MESSAGE_ZERO, [$key])->getLiteralData()->getData(),
        );

        $message = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage("Hello"),
            [$key->toPublic()],
        );
        $this->assertSame(
            "Hello",
            OpenPGP::decrypt($message, [$key])->getLiteralData()->getData(),
        );
    }

    public function testSecretKeyWithoutZeroOctetDecrypts()
    {
        $key = OpenPGP::readPrivateKey(self::KEY);
        $secret = $key->getSubkeys()[0]->getKeyPacket()->getKeyMaterial()->toBytes();
        $this->assertNotSame("\x00", $secret[0]);

        $this->assertSame(
            self::TEXT,
            OpenPGP::decryptMessage(self::MESSAGE, [$key])->getLiteralData()->getData(),
        );
    }
}
