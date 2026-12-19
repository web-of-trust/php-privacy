Key managerment
===============

### Generate new key pair

Rsa key type:
```php
const PASSPHRASE = 'Your passphase';
const USER_ID = 'Your name <name@example.com>';
$privateKey = OpenPGP::generateKey(
    [USER_ID],
    PASSPHRASE,
    type: KeyType::Rsa,
    rsaKeySize: RSAKeySize::Normal,
);
file_put_contents('privateKey.asc', $privateKey->armor());
$publicKey = $privateKey->toPublic();
echo $publicKey; // '-----BEGIN PGP PUBLIC KEY BLOCK ... '
```

Ecc key type (uses EcDsa/EdDsaLegacy algorithm for signing & Ecdh algorithm for encryption):
```php
const PASSPHRASE = 'Your passphase';
const USER_ID = 'Your name <name@example.com>';
$privateKey = OpenPGP::generateKey(
    [USER_ID],
    PASSPHRASE,
    type: KeyType::Ecc,
    curve: Ecc::Secp521r1,
);
file_put_contents('privateKey.asc', $privateKey->armor());
$publicKey = $privateKey->toPublic();
echo $publicKey; // '-----BEGIN PGP PUBLIC KEY BLOCK ... '
```

Curve25519 key type (uses Ed25519 algorithm for signing & X25519 algorithm for encryption):
```php
const PASSPHRASE = 'Your passphase';
const USER_ID = 'Your name <name@example.com>';
$privateKey = OpenPGP::generateKey(
    [USER_ID],
    PASSPHRASE,
    type: KeyType::Curve25519,
);
file_put_contents('privateKey.asc', $privateKey->armor());
$publicKey = $privateKey->toPublic();
echo $publicKey; // '-----BEGIN PGP PUBLIC KEY BLOCK ... '
```

Curve448 key type (uses Ed448 algorithm for signing & X448 algorithm for encryption):
```php
const PASSPHRASE = 'Your passphase';
const USER_ID = 'Your name <name@example.com>';
$privateKey = OpenPGP::generateKey(
    [USER_ID],
    PASSPHRASE,
    type: KeyType::Curve448,
);
file_put_contents('privateKey.asc', $privateKey->armor());
$publicKey = $privateKey->toPublic();
echo $publicKey; // '-----BEGIN PGP PUBLIC KEY BLOCK ... '
```

### Post-quantum encryption subkeys

Keys with an ML-KEM-768+X25519 encryption subkey (RFC 9980, algorithm 35), a
version 4 subkey or part of a version 6 key, are read like any other key. The
library does not generate them; add one with other software. Sequoia adds one
to a version 6 key with
`sq key subkey add --cipher-suite mldsa65-ed25519 --can-encrypt universal`
(Sequoia 1.5.1 refuses version 4 keys here).

The subkey is used only when PHP has the ML-KEM-768 functions of ext/sodium
(PHP 8.6 or later, built against libsodium 1.0.22 or later). Without them it
is skipped: messages are encrypted to another encryption subkey of the key,
if there is one, and messages encrypted to it cannot be decrypted.

Which subkey a message is encrypted to is set by
[encryptionKeySelection](configuration.md#encryptionkeyselection-new). By
default it is the newest valid encryption subkey, so add the post-quantum
subkey after the traditional one if it is to be used.

```php
use OpenPGP\Packet\Key\MlKem768X25519SessionKeyCryptor;

if (MlKem768X25519SessionKeyCryptor::isSupported()) {
    // ML-KEM-768+X25519 subkeys can be used for encryption and decryption.
}
```

### Key reading

Key reading from armored key strings
```php
const PASSPHRASE = 'Your passphase';
$armoredPublicKey = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
$armoredPrivateKey = '-----BEGIN PGP PRIVATE KEY BLOCK-----';

$publicKey = OpenPGP::readPublicKey($armoredPublicKey);
$privateKey = OpenPGP::decryptPrivateKey($armoredPrivateKey, PASSPHRASE);
```

### Keys without the secret primary key

A secret key may come without the secret part of its primary key, for example
when the primary key is kept offline and only the subkeys are used day to day
(RFC 9580, section 10.2). `OpenPGP::readPrivateKey()` and
`OpenPGP::decryptPrivateKey()` read such a key if at least one subkey holds
secret key material. It signs with a signing subkey and decrypts with its
encryption subkeys. Certifying, adding user IDs or subkeys and revoking need
the secret primary key; for these, `getSecretKeyPacket()` throws a
`RuntimeException`: "The primary key holds no secret key material."

### Certify a key

Certify a key by using the private key:
```php
const PASSPHRASE = 'Your passphase';
$armoredPublicKey = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
$armoredPrivateKey = '-----BEGIN PGP PRIVATE KEY BLOCK-----';

$publicKey = OpenPGP::readPublicKey($armoredPublicKey);
$privateKey = OpenPGP::decryptPrivateKey($armoredPrivateKey, PASSPHRASE);

$certifiedKey = $privateKey->certifyKey($publicKey);
$certifiedKey->isCertified($privateKey->toPublic());
echo $certifiedKey; // '-----BEGIN PGP PUBLIC KEY BLOCK ... '
```

### Revoke a key

Revoke a key by using the private key:
```php
const PASSPHRASE = 'Your passphase';
$armoredPublicKey = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
$armoredPrivateKey = '-----BEGIN PGP PRIVATE KEY BLOCK-----';

$publicKey = OpenPGP::readPublicKey($armoredPublicKey);
$privateKey = OpenPGP::decryptPrivateKey($armoredPrivateKey, PASSPHRASE);

$revokedKey = $privateKey->revokeKey($publicKey);
$revokedKey->isRevoked($privateKey->toPublic());
echo $revokedKey; // '-----BEGIN PGP PUBLIC KEY BLOCK ... '
```
