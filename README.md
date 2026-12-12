PHP Privacy - The OpenPGP library in PHP language
=================================================
PHP Privacy is an implementation of the OpenPGP standard in PHP language.
It implements [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html),
[RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) and
provides encryption with public key or symmetric cryptographic algorithms,
digital signatures, compression, and key management.

> [!NOTE]
> **Interoperability**
>
> PHP Privacy is part of the [OpenPGP interoperability test suite](https://tests.sequoia-pgp.org/). Through its Stateless OpenPGP command line tool, it is tested there against other OpenPGP implementations.

## Requirement
* PHP 8.5.x or later,
* [phpseclib4](https://github.com/phpseclib/phpseclib) library provides cryptography algorithms,
* [Argon2](https://github.com/P-H-C/phc-winner-argon2) for Argon2 string-to-key,
* [pqcrypto-compat](https://github.com/paragonie/pqcrypto_compat) for ML-DSA, ML-KEM Post-Quantum Cryptography,
* (optional) [ext-pqcrypto](https://github.com/paragonie/ext-pqcrypto) for SLH-DSA Post-Quantum Cryptography (Stateless Hash-Based Signatures),
* (optional) the FFI extension and libargon2, for Argon2 string-to-key where
  the `argon2` program cannot be used (see below),
* (optional) PHPUnit to run tests,

## Features
* Support data signing & encryption.
* Support key management: key generation, key reading, key decryption.
* Support public-key algorithms: [RSA](https://www.rfc-editor.org/rfc/rfc3447),
  [ECDSA](https://www.rfc-editor.org/rfc/rfc6979),
  [EdDSA](https://www.rfc-editor.org/rfc/rfc8032)
  and [ECDH](https://en.wikipedia.org/wiki/Elliptic-curve_Diffie%E2%80%93Hellman).
* Support Post-Quantum Cryptography algorithms:
  [Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf), 
  [Module-Lattice-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf),
  [Stateless Hash-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf).
* Support symmetric ciphers: Blowfish, Twofish,
  [AES](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf),
  [Camellia](https://www.rfc-editor.org/rfc/rfc3713).
* Support AEAD ciphers: [EAX](https://seclab.cs.ucdavis.edu/papers/eax.pdf),
  [OCB](https://tools.ietf.org/html/rfc7253),
  [GCM](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38d.pdf).
* Support hash algorithms: SHA-256, SHA-384, SHA-512, SHA-224, SHA3-256, SHA3-512.
* Support compression algorithms: Zip, Zlib, BZip2.
* Support [ECC](https://en.wikipedia.org/wiki/Elliptic-curve_cryptography) curves:
  [secp256r1, secp384r1, secp521r1](https://www.rfc-editor.org/rfc/rfc6090),
  [brainpoolP256r1, brainpoolP384r1, brainpoolP512r1](https://www.rfc-editor.org/rfc/rfc5639),
  [Curve25519, Curve448](https://www.rfc-editor.org/rfc/rfc7748),
  [Ed25519, Ed448](https://www.rfc-editor.org/rfc/rfc8032).
* Support public-key algorithms, symmetric ciphers & hash algorithms
  for signature verification & message decryption (backward compatibility):
  DSA (only with `Config::setAllowDsa(true)`, which an ElGamal subkey of
  a DSA key needs as well), ElGamal, TripleDES, IDEA, CAST5, MD5, SHA-1,
  RIPEMD-160.
  Signatures over MD5, SHA-1 and RIPEMD-160 are accepted only before the
  cutoff dates of the standard policy of Sequoia PGP (`Signature::verify()`).

## Installation
Via [Composer](https://getcomposer.org)
```bash
$ composer require php-privacy/openpgp
```
or just add it to your `composer.json` file directly.
```javascript
{
    "require": {
        "php-privacy/openpgp": "^3.0"
    }
}
```

## Argon2 over FFI

By default the Argon2 string-to-key runs the `argon2` program, or libsodium
when the program is not found (libsodium supports only a parallelism of 1).
The `argon2` program takes the salt as a command line argument, which cannot
carry a zero octet. Keys and messages from others whose Argon2 salt contains a
zero octet can therefore not be unlocked that way.

`Config::setArgon2Ffi(true)` computes Argon2 with libargon2 over FFI instead:

* install libargon2 (for example the package `libargon2-1` on Debian and
  Ubuntu);
* enable FFI in `php.ini` (`ffi.enable`), only where it is needed;
* call `Config::setArgon2Ffi(true)`; set the library with
  `Config::setArgon2FfiLibrary()` if it is not found as `libargon2.so.1`. The
  library path should come from the configuration of the operator, never from
  input.

When the setting is on and FFI or the library is not available, an exception
is thrown; there is no silent fallback.

## Configuration
Settings such as the preferred algorithms, the RFC preset and the limits for
reading messages are static methods of `OpenPGP\Common\Config`. Set them once,
before you generate keys or read and write messages.
The defaults suit most uses; on a server that reads messages from others,
consider lowering the limit on decompressed data.
See [docs/configuration.md](docs/configuration.md) for every setting and
[docs/reading-messages-from-others.md](docs/reading-messages-from-others.md)
for the limits.

DSA keys are off by default: RFC 9580, section 12.5 says that an
implementation must not sign or verify with them. This affects old keys
with a DSA primary key, usually with an Elgamal subkey. Such a certificate
is not usable by default, and a signature made with it is not verified.
To check old DSA signatures, turn it on:

```php
use OpenPGP\Common\Config;

Config::setAllowDsa(true);
```

## Basic usage of PHP Privacy
Sign and verify cleartext message
```php
<?php declare(strict_types=1);

require_once 'vendor/autoload.php';

use OpenPGP\OpenPGP;

$armoredPublicKey = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
$armoredPrivateKey = '-----BEGIN PGP PRIVATE KEY BLOCK-----';
$passphrase = 'Your passphrase';

$publicKey = OpenPGP::readPublicKey($armoredPublicKey);
$privateKey = OpenPGP::decryptPrivateKey($armoredPrivateKey, $passphrase);
$cleartextMessage = OpenPGP::createCleartextMessage('Hello, PHP Privacy!');
$signedMessage = $cleartextMessage->sign([$privateKey]);
$verifications = $signedMessage->verify([$publicKey]);
```

## Licensing
[BSD 3-Clause](LICENSE)

    For the full copyright and license information, please view the LICENSE
    file that was distributed with this source code.
