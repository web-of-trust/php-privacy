# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## 1.0.0 - released 2023-06-06
- First major release

## 1.0.1 - released 2023-06-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.0.0...1.0.1)
- Re-format code by psalm recomendations

## 1.0.2 - released 2023-06-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.0.1...1.0.2)
- Validate subkey packet when decrypt private key
- Migrate phpunit XML configuration

## 1.0.3 - released 2023-06-15
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.0.2...1.0.3)
- Add S2K hash configuration

## 1.0.4 - released 2023-06-2
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.0.3...1.0.4)
- Refactor checksum computing of session key
- Refactor string to key

## 1.1.0 - released 2023-12-16
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.0.4...1.1.0)
- Support AEAD algorithms: EAX, OCB, GCM. 
- Supporp key and signature version 5.

## 1.1.1 - released 2024-01-17
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.0...1.1.1)
- Refactor user and subkey validate. 
- Refactor key material validate.

## 1.1.2 - released 2024-01-18
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.1...1.1.2)
- Fix ElGamal input validation.

## 1.1.3 - released 2024-03-05
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.2...1.1.3)
- Refactor comparisons & for loops.
- Remove EOL after chunk split base64 string.

## 1.1.4 - released 2024-03-18
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.3...1.1.4)
- Add OpenPGP readPublicKeys method.
- Add RevocationReasonTag parameter to revoke methods.

## 1.1.5 - released 2024-03-18
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.4...1.1.5)
- Refactor isRevoked methods.

## 1.1.6 - released 2024-03-22
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.5...1.1.6)
- Refactor get key strength of key packet.
- Pass preferred symmetric to secret key packet encrypt

## 1.1.7 - released 2024-03-27
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.6...1.1.7)
- Refactor OpenPGP revokeKey method.

## 1.1.8 - released 2024-08-27
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.7...1.1.8)
- Add checksum to none encrypted secret key packet.

## 1.1.9 - released 2024-09-06
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.8...1.1.9)
- Remove random prefix & MDC packet.
- Fix gcm encryptor.
- Add salt notation to signature.

## 1.1.10 - released 2024-09-09
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.9...1.1.10)
- Refactor cleartext signature framework.
- Add getSessionKey method to EncryptedMessage.

## 1.1.11 - released 2024-09-11
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.10...1.1.11)
- Fix partial packet reader.
- Fix AEAD Protected Data encrypt/decrypt.

## 1.1.12 - released 2024-09-12
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.11...1.1.12)
- Fix packet reader.
- Fix aead crypt.

## 1.1.13 - released 2024-09-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.12...1.1.13)
- Support partial body length.

## 1.1.14 - released 2024-09-18
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.13...1.1.14)
- Reverse order OPS packets.
- Change SALT_NOTATION
- Refactor ECDH session key cryptor contants
- Add build one-pass signature packet from signature packet

## 1.2.0 - released 2024-09-19
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.1.14...1.2.0)
- Support reading openpgp message & key from binary string.

## 1.2.1 - released 2024-09-25
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.0...1.2.1)
- Change VERSION const.
- Change SALT_NOTATION const.
- Fix armor text dash escape.

## 1.2.2 - released 2024-09-30
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.1...1.2.2)
- Refactor code with phpactor.
- Add PHP Privacy Examples.

## 1.2.3 - released 2024-10-10
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.2...1.2.3)
- Refactor package partial encode.

## 1.2.4 - released 2024-10-22
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.3...1.2.4)
- Disable symmetric padding.

## 1.2.5 - released 2024-11-05
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.4...1.2.5)
- Refactor decode public key packet from bytes.
- Refactor decode secret key packet from bytes.
- Refactor generate secret key packet.
- Refactor encrypt secret key packet.
- Refactor decrypt secret key packet.

## 1.2.6 - released 2025-12-30
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.6...1.2.5)
- Fix dash-escape armor text.

## 1.2.7 - released 2026-01-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.7...1.2.6)
- Fix precision loss warning.

## 1.2.8 - released 2026-02-25
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.7...1.2.8)
- Fix creation of dynamic property is deprecated.
- Fix implicit conversion from float to int loses precision.

## 1.2.9 - released 2026-02-27
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.8...1.2.9)
- Refactor key material constructor.
- Use rsa openssl sign & verify if available.

## 1.2.10 - released 2026-06-04
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.9...1.2.10)
- Reduce memory usage of S2K iteration

## 1.2.11 - released 2026-11-09
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.10...1.2.11)
- ECDH subkeys are unusable by other OpenPGP implementations: reserved KDF octet is 0x00, RFC 6637 requires 0x01

## 1.2.12 - released 2026-11-09
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.11...1.2.12)
- Remove ECDHPublicKeyMaterial::$reserved property

## 1.2.13 - released 2026-11-14
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.12...1.2.13)
- Restore ECDHPublicKeyMaterial::$reserved property

## 1.2.14 - released 2026-11-15
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.13...1.2.14)
- Fix chr deprecated argument in PHP 8.3 & later
- Walk an offset instead of shortening the string in AeadEncryptedData::crypt & AbstractPacket::partialEncode()
- Reduce memory usage of S2K iteration - #10

## 1.2.15 - released 2026-11-15
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/1.2.14...1.2.14)
- S2K::produceKey hash the sequence incrementally instead of building it

## 2.0.0 - released 2024-10-01
- Release to major version 2

## 2.0.1 - released 2024-10-10
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.0.1...2.0.1)
- Refactor Montgomery Curve Enum
- Refactor generate Montgomery secret key
- Refactor package encode

## 2.0.2 - released 2024-10-22
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.0.1...2.0.2)
- Disable symmetric padding.

## 2.0.3 - released 2024-11-05
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.0.2...2.0.3)
- Refactor decode public key packet from bytes.
- Refactor decode secret key packet from bytes.
- Refactor generate secret key packet.
- Refactor encrypt secret key packet.
- Refactor decrypt secret key packet.
- Add key version enum.

## 2.0.4 - released 2024-11-16
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.0.3...2.0.4)
- Refactor AEAD crypt.

## 2.0.5 - released 2024-12-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.0.4...2.0.5)
- Fix calculate number of byte processed of AeadEncryptedData.

## 2.1.0 - released 2024-12-14
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.0.5...2.1.0)
- Add `generateSessionKey`, `encryptSessionKey`, `decryptSessionKey` methods to high level API.
- Refactor OpenPGP key classes.
- Add preset RFC enum: RFC4880, RFC9580
- Remove `useV6Key` config.

## 2.1.1 - released 2025-01-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.1.0...2.1.1)
- Unwrap compressed before compress.
- Fix compression argument passing to compress message.

## 2.2.0 - released 2025-12-03
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.1.1...2.2.0)
- Remove is long sub packet.
- Remove multi part armored message.

## 2.2.1 - released 2025-12-30
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.0...2.2.1)
- Fix dash-escape armor text.

## 2.2.2 - released 2026-01-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.1...2.2.2)
- Fix precision loss warning.
- Support Symfony Process 8.0

## 2.2.3 - released 2026-02-25
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.2...2.2.3)
- Fix creation of dynamic property is deprecated.
- Fix implicit conversion from float to int loses precision.

## 2.2.4 - released 2026-02-27
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.3...2.2.4)
- Refactor key material constructor.
- Use rsa openssl sign & verify if available.

## 2.2.5 - released 2026-03-05
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.4...2.2.5)
- Use sodium curve25519 ecdh if ivailable.
- Use openssl ecdh if available.
- Use openssl rsa encrypt, decrypt if available.

## 2.2.6 - released 2026-03-06
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.5...2.2.6)
- Refactor montgomery session key cryptor.

## 2.2.7 - released 2026-03-26
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.6...2.2.7)
- Remove const typing to stay PHP 8.1 compatible.

## 2.2.8 - released 2026-06-04
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.7...2.2.8)
- Reduce memory usage of S2K iteration

## 2.2.9 - released 2026-11-08
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.8...2.2.9)
- Merge pull request #12: Read signature expiration time as seconds after signing, and expiration times of zero as never

## 2.2.10 - released 2026-11-09
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.9...2.2.10)
- ECDH subkeys are unusable by other OpenPGP implementations: reserved KDF octet is 0x00, RFC 6637 requires 0x01

## 2.2.11 - released 2026-11-09
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.10...2.2.11)
- Remove ECDHPublicKeyMaterial::$reserved property

## 2.2.12 - released 2026-11-14
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.11...2.2.12)
- Restore ECDHPublicKeyMaterial::$reserved property

## 2.2.13 - released 2026-11-15
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.12...2.2.13)
- Fix chr deprecated argument in PHP 8.3 & later
- Walk an offset instead of shortening the string in Aead crypt & partial encode packet
- S2K::produceKey hash the sequence incrementally instead of building it

## 2.2.14 - released 2026-11-21
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.13...2.2.14)
- Zero-fill EdDSALegacy R and S to 32 octets before verifying
- Add SessionKey::toBytesWithChecksum() and harden fromBytes()
- Left-pad RSA signatures to the modulus length before verifying
- Try every matching decryption subkey, not only the newest

## 2.2.15 - released 2026-11-23
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.14...2.2.15)
- Pass SHA-3 hash names to phpseclib as "sha3-256" and "sha3-512"
- Zero-fill the Ed25519 legacy seed to 32 octets when loading a secret key
- AEAD: encrypt empty data as one empty chunk again
- X25519/X448: read and write the symmetric algorithm octet of a v3 PKESK
- Use v6 PKESK with v2 SEIPD and v3 PKESK with v1 SEIPD
- Hash the hashed subpacket area as received
- GCM: verify the authentication tag when decrypting
- Write canonical MPIs for RSA and EdDSA legacy signatures

## 2.2.16 - released 2026-11-25
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.15...2.2.16)
- Limit the size and nesting of decompressed data
- Ignore revocation signatures that do not verify

## 2.2.17 - released 2026-11-26
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.16...2.2.17)
- Count the key expiration time from the key creation time
- Do not verify with or encrypt to an expired key
- Decode packets and subpackets in linear time
- Check the grammar of an encrypted message when it is read
- OCB: process long input in linear time

## 2.2.18 - released 2026-11-27
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.17...2.2.18)
- EdDSA legacy: read R and S only within the signature
- Compare tags and checksums in constant time
- Add a setting to reject compression algorithms when reading
- Document configuration and reading messages from others
- Use SEIPD version 1 when no AEAD algorithm is chosen

## 2.2.19 - released 2026-11-29
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.18...2.2.19)
- Use OpenSSL for OCB when it offers the cipher
- Ignore unknown non-critical elements when parsing

## 2.2.20 - released 2026-12-01
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.19...2.2.20)
- Load the Ed25519/Ed448 secret key into phpseclib only when it is used
- Check the KDF parameters of an ECDH key before use
- Validate Argon2 parameters and limit their memory
- Pad the X25519/X448 public key derived from a secret key to full length
- Pad the Curve25519 ECDH public key derived from a secret key to full length
- Use only self-signatures that verify
- Never reject armor because of the checksum line

## 2.2.21 - released 2026-12-05
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.20...2.2.21)
- Reject signatures with a critical subpacket that is not understood
- Do not verify signatures dated in the future or before their key
- Check the signature type of a signature over data
- Return a result for a signature that no given key can check
- Give one error for every failed decryption with a private key
- Raise an exception of the library for malformed packet data
- Reject a packet that is shorter than its length header

## 2.2.22 - released 2026-12-09
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.21...2.2.22)
- Use a fixed message in testPasswordErrorIsUnchanged
- CI: run the matrix on the PHP versions it names, add PHP 8.6
- Add ML-KEM-768+X25519 encryption (RFC 9980, algorithm 35)
- Do not pass key material as arguments; clear it after use
- Do not verify signatures over MD5, SHA-1 and RIPEMD-160 after their cutoff
- Add docs/README.md that points to docs/index.md
- Docs: weak hash algorithms are verified only before their cutoff
- Read, decrypt and encrypt ML-KEM-768+X25519 (RFC 9980, algorithm 35) with PHP 8.6 and libsodium 1.0.22 or later
- Choose which encryption keys of a recipient are used, the newest by default
- Reject ML-KEM-768+X25519 in a version 4 primary key
- Fix PHP 8.1: use integer keys for the hash cutoff constants
- Do not encrypt, sign, or verify with RSA keys below 2048 bits
- Check the grammar of the decrypted content of an encrypted message
- Do not verify a signature made while the key or its user IDs were revoked
- Use only encrypted session keys whose version matches the SEIPD packet
- Do not decrypt a version 6 secret with an S2K over MD5, SHA-1 or RIPEMD-160
- Ignore subkeys, signatures and session keys of unknown versions or algorithms
- Sign the data of a text signature as given, apart from line endings
- Keep lines of the signed text that look like armor headers
- Reject key packets that are not read as received
- Use the version of the key packet in the HKDF info of AEAD key protection
- Accept only a primary key binding signature as the embedded signature
- Read the embedded signature also from the unhashed subpackets
- Check the grammar of a signed message when it is read
- Do not pass passphrases and secret key material as visible arguments

## 2.3.0 - released 2026-12-10
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.2.22...2.3.0)
- Write the armor checksum line by default
- Add a setting to compute Argon2 with libargon2 over FFI
- Compute the Curve25519 shared secret from the secret key as stored
- Compute the X25519 shared secret from the secret key as stored
- Try each decryption key for a hidden recipient
- Do not sign or verify with DSA keys unless Config::setAllowDsa(true)
- Give a clear exception for an Argon2 salt with a zero octet
- Add a SOP command line interface (bin/sop)
- Do not write the issuer key ID subpacket in version 6 signatures
- Read an ECDH session key padded to 40 octets
- Sign with the signing subkey of a key
- Read literal data inside nested compressed data packets
- Reject a first partial body length shorter than 512 octets
- bin/sop: two warnings, encrypt profiles and Argon2 over FFI
- Do not decrypt a version 6 secret protected with Simple S2K
- Leave out a certificate of an unknown version when reading several
- Give one error for every failed PKESK in decryptSessionKey()
- Pad the RSA ciphertext to the length of the modulus

## 2.3.1 - released 2026-12-13
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.3.0...2.3.1)
- Treat issuer subpackets as hints and try each embedded signature
- Follow the recipient's preferences for the hash and the AEAD pair
- Judge the signing key at the time of the signature
- Pass over a ciphertext with two leading zero octets in the test
- Pad the X448 public key in the key derivation of a PKESK
- Rename bin/sop to bin/php-privacy-sop
- Add a setting to decrypt a v3 PKESK with a v2 SEIPD packet
- Pass over ciphers that must not be used for encryption
- Refuse to sign with a revoked or expired key
- Treat a signature as malformed if a hashed issuer fingerprint has the wrong version
- Give bin/php-privacy-sop the exit codes for unknown algorithms and unusable keys
- Mention the OpenPGP interoperability test suite in the README

## 2.3.2 - released 2026-12-18
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.3.1...2.3.2)
- Omit the Hash armor header for v6 cleartext signatures
- Reject malformed MPIs in v6 signature and PKESK packets
- Accept only the Hash armor header in a cleartext signed message
- Read an armor header with an empty value
- Undo dash-escaping before trimming cleartext lines
- Skip unusable certificates of a bundle in sop encrypt
- Read secret keys whose primary key is public
- Remove the bin/sop wrapper

## 2.3.3 - released 2026-12-30
[Full Changelog](https://github.com/web-of-trust/php-privacy/compare/2.3.2...2.3.3)
- Update the docs for the recent fixes
- Add the Alice and Bob example chain
- Add a workbench to try the example chain in the browser
- Bring the single examples into the form of the chain
- Add --with-key to verify and inline-verify
- Reject key material that phpseclib does not load as a key
- Allow generating a v6 key without User ID
