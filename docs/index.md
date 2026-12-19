PHP Privacy
===========

## Introduction
PHP Privacy is an implementation of the OpenPGP standard in PHP language.
It implements [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580) and
provides encryption with public key or symmetric cryptographic algorithms,
digital signatures, compression, and key management.

## Features
1. Support data signing & encryption.
2. Support key management: key generation, key reading, key decryption.
3. Support public-key algorithms: [RSA](https://www.rfc-editor.org/rfc/rfc3447),
  [ECDSA](https://www.rfc-editor.org/rfc/rfc6979),
  [EdDSA](https://www.rfc-editor.org/rfc/rfc8032)
  and [ECDH](https://en.wikipedia.org/wiki/Elliptic-curve_Diffie%E2%80%93Hellman).
4. Support Post-Quantum Cryptography algorithms:
  [Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf), 
  [Module-Lattice-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf),
  [Stateless Hash-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf).
5. Support symmetric ciphers: Blowfish, Twofish,
  [AES](https://www.rfc-editor.org/rfc/rfc3394),
  [Camellia](https://www.rfc-editor.org/rfc/rfc3713).
6. Support AEAD ciphers: [EAX](https://seclab.cs.ucdavis.edu/papers/eax.pdf),
  [OCB](https://tools.ietf.org/html/rfc7253),
  [GCM](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38d.pdf).
7. Support hash algorithms: SHA-256, SHA-384, SHA-512, SHA-224, SHA3-256, SHA3-512.
8. Support compression algorithms: Zip, Zlib, BZip2.
9. Support [ECC](https://en.wikipedia.org/wiki/Elliptic-curve_cryptography) curves:
  [secp256r1, secp384r1, secp521r1](https://www.rfc-editor.org/rfc/rfc6090),
  [brainpoolP256r1, brainpoolP384r1, brainpoolP512r1](https://www.rfc-editor.org/rfc/rfc5639),
  [Curve25519, Curve448](https://www.rfc-editor.org/rfc/rfc7748),
  [Ed25519, Ed448](https://www.rfc-editor.org/rfc/rfc8032).
10. Support public-key algorithms, symmetric ciphers & hash algorithms
  for signature verification & message decryption (backward compatibility):
  DSA (only with `Config::setAllowDsa(true)`, which an ElGamal subkey of
  a DSA key needs as well), ElGamal, TripleDES, IDEA, CAST5, MD5, SHA-1,
  RIPEMD-160.
  Signatures over MD5, SHA-1 and RIPEMD-160 are accepted only before the
  cutoff dates of the standard policy of Sequoia PGP (`Signature::verify()`).

## Documentation
Read the pages in this order:

1. [Installation](installation.md)
2. [Configuration](configuration.md): every setting, its default and when to change it.
3. [Alice and Bob](alice-and-bob.md): the basic words, and seven short
  scripts from generating keys to refusing a broken message.
4. [Key management](key-managerment.md)
5. [Cleartext signing](cleartext-singing.md)
6. [Message signing & encryption](message-sign-encrypt.md)
7. [Reading messages from others](reading-messages-from-others.md):
  the limits on compressed data and on the shape of a message,
  and how to catch the exception they throw.
8. [SOP command line interface](sop.md): `bin/php-privacy-sop`, its subcommands and exit codes.

Runnable scripts are in [examples](../examples/README.md).
