PHP Privacy installation
========================

## Requirement
* PHP 8.5.x or later,
* [phpseclib](https://github.com/phpseclib/phpseclib) library provides cryptography algorithms,
* [Argon2](https://github.com/P-H-C/phc-winner-argon2) for Argon2 string-to-key
* pqcrypto-compat](https://github.com/paragonie/pqcrypto_compat) for ML-DSA, ML-KEM Post-Quantum Cryptography,
* (optional) [ext-pqcrypto](https://github.com/paragonie/ext-pqcrypto) for SLH-DSA Post-Quantum Cryptography (Stateless Hash-Based Signatures),
* (optional) the `gmp` extension: it makes reading keys on Curve25519 (Ed25519, X25519) much faster, for example about 1.5 ms instead of 41 ms for an Ed25519 public key,
* (optional) the `openssl` extension: with an OpenSSL that offers AES-OCB (tested with 1.1.1 and 3.x), OCB runs in OpenSSL, for example about 1.5 ms instead of about 400 ms to encrypt or decrypt 1 MiB with AES-256,
* (optional) the `sodium` extension: X25519 key agreement and the consistency check of an Ed25519 secret key run in libsodium. Without it, unlocking a version 6 Ed25519 key loads it into phpseclib, which costs about 20 ms more with `gmp` and about 150 ms more without `gmp`,
* (optional) PHPUnit to run tests,

## Installation
The recommended installation method is using [Composer](https://getcomposer.org)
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

## Configuration
The settings are static and apply to the whole PHP process.
[Configuration](configuration.md) lists every setting with its default.

```php
<?php declare(strict_types=1);

require_once 'vendor/autoload.php';

use OpenPGP\Common\Config;

// Set preferred hash algorithm.
Config::setPreferredHash($hash);

// Set preferred symmetric algorithm.
Config::setPreferredSymmetric($symmetric);

// Set preferred AEAD algorithm.
Config::setPreferredAead($aead);

// Set preferred compression algorithm.
Config::setPreferredCompression($compression);

// Set AEAD protection.
Config::setAeadProtect($protect);

// Preset RFC9580.
Config::presetRFC9580();
```
