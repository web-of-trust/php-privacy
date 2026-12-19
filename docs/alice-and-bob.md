Alice and Bob
=============

Alice and Bob want to write to each other so that nobody else can read
their messages, and so that each knows the other wrote them. This page
follows them through seven steps. Each step is a short script in
[examples/chain](../examples/chain), with a few functions that hold
the calls to the library. Run them all with:

```
php examples/chain/run.php
```

or one step alone, for example `php examples/chain/03-encrypt-decrypt.php`.

## The words used here

* **Key pair:** two halves made together. The **secret key** stays with its
  owner. The **public key** is given to everyone who wants to write to the
  owner or check the owner's signatures.
* **Encrypt:** turn a message into data that only the holder of a secret key
  can turn back. Anyone with the public key can encrypt; only the owner can
  decrypt.
* **Signature:** a few octets made with a secret key over a message. With the
  public key, anyone can check that the message comes from the owner and was
  not changed.
* **Fingerprint:** a long number that names a key. Two keys with the same
  fingerprint are the same key.
* **Revocation:** a signature by which the owner says that a key must not be
  used any more.

## 1. Alice and Bob generate their keys

[01-generate-keys.php](../examples/chain/01-generate-keys.php):
`generateKeyFor()` calls `OpenPGP::generateKey()` with
`KeyType::Curve25519`. That makes a version 6 key (RFC 9580) with an
Ed25519 primary key for signing and an X25519 subkey for encryption. The
passphrase protects the secret key when it is written out with `armor()`;
`exportSecretKey()` writes it out, and `unlockKey()` reads it back with
`OpenPGP::decryptPrivateKey()`.

## 2. They exchange public keys

[02-exchange-keys.php](../examples/chain/02-exchange-keys.php):
`publicKeyOf()` gives the armored public key, which holds no secret.
`readReceivedKey()` reads it with `OpenPGP::readPublicKey()`,
`describeKey()` lists what it holds, and
`receivePublicKey()` accepts it
only if its fingerprint is the one its owner gave by another way, in person
or on the phone. Without that check, someone in the middle could hand Alice
their own key under Bob's name.

## 3. Alice encrypts to Bob, Bob decrypts

[03-encrypt-decrypt.php](../examples/chain/03-encrypt-decrypt.php):
`encryptFor()` calls `OpenPGP::encrypt()` with Bob's public key;
`decryptWith()` calls `OpenPGP::decryptMessage()` with Bob's secret key.
Alice's key cannot decrypt the message, although she wrote it.

## 4. Alice signs and encrypts in one step

[04-sign-and-encrypt.php](../examples/chain/04-sign-and-encrypt.php):
`signAndEncrypt()` passes Alice's secret key as `signingKeys` to
`OpenPGP::encrypt()`. `decryptAndVerify()` decrypts with Bob's secret key
and checks the signature with Alice's public key. Checked against another
key, the signature does not verify.

## 5. Alice signs a file with a detached signature

[05-detached-signature.php](../examples/chain/05-detached-signature.php):
`signDetached()` calls `OpenPGP::signDetached()`; the file stays as it is
and the signature is a separate small file, as with software releases.
`verifyDetached()` checks it with Alice's public key. If the file changes,
the signature does not verify.

## 6. Bob revokes his key

[06-revoke.php](../examples/chain/06-revoke.php): `revoke()` calls
`OpenPGP::revokeKey()` and returns the revoked public key, which Bob gives
to the others like any public key. When Alice then encrypts to it,
`OpenPGP::encrypt()` throws an `InvalidArgumentException`: the key is
revoked.

## 7. Bob refuses a broken message

[07-reject-broken.php](../examples/chain/07-reject-broken.php):
`readSafely()` decrypts a message and turns a refusal into a reason instead
of an uncaught exception. A message changed on the way gives "Decryption
failed."; something that is not a message at all ends in another exception,
which is caught as well. [Reading messages from others](reading-messages-from-others.md)
explains the limits to set for messages from others.
