Reading messages from others
============================

A message that you did not write yourself can be broken, or made to do
harm: a few kilobytes of compressed data that grow to gigabytes, compressed
packets nested in each other, or packets placed where they do not belong.
The library checks for these when it reads a message, and throws an
exception when a check fails.

## The limits

Three settings in `OpenPGP\Common\Config` decide what is accepted. All three
are on by default. See [Configuration](configuration.md) for every setting.

| Setting | Default | Refuses | Exception |
|---|---|---|---|
| `setMaxDecompressedSize(int)` | 64 MiB | compressed data that produces more octets than the limit; all compressed data packets of one message, side by side or nested, share the limit | `RuntimeException`: "Decompressed data exceeds the limit of … octets." |
| `setMaxCompressionNesting(int)` | 8 | compressed data packets nested deeper than the limit | `RuntimeException`: "Compressed data packets are nested too deeply." |
| `setCheckMessageGrammar(bool)` | `true` | an encrypted message that is not session key packets followed by exactly one encrypted data packet (RFC 9580, section 10.3); marker and padding packets are skipped | `RuntimeException`: "Packet … is out of place in an encrypted message (RFC 9580, section 10.3)." |

Set the limits once, at start-up, before the first message is read:

```php
use OpenPGP\Common\Config;

Config::setMaxDecompressedSize(1024 * 1024); // 1 MiB
Config::setMaxCompressionNesting(1);
```

Choose the size limit from the largest message you expect, not from the
memory of the server: the decompressed data is held in memory.

## When the exception comes

- The grammar is checked when an encrypted message is read
  (`OpenPGP::readEncryptedMessage()`).
- Compressed data is decompressed when the packets inside it are read: for an
  encrypted message when it is decrypted (`OpenPGP::decrypt()`), for a signed
  or literal message when it is read.

Both limits count while the data is decompressed, so the library stops as soon
as a limit is passed, without decompressing the rest.

## Checks without a setting

Two checks have no setting and are always on:

- A cleartext signed message may carry only the `Hash` armor header before
  the text (RFC 9580, section 7.1). `OpenPGP::readSignedMessage()` refuses
  any other header there with an `UnexpectedValueException`: "Only the Hash
  armor header is permitted in a cleartext signed message."
- In a version 6 signature or PKESK packet, every MPI must have the bit count
  of its value and no leading zero octet (RFC 9580, section 3.2). A packet
  that breaks this is skipped when a message is read, like a packet of an
  unknown version: such a signature does not verify, and such a session key
  packet is not used.

## Catching it

Except for the skipped packets, every check above throws a
`RuntimeException`, and so does a failed decryption in most cases. With
passwords only, a wrong password usually gives "Session key decryption
failed."; a failed integrity check gives "Modification detected." or
"Authentication tag mismatch!". With a private key, every failure of the
session key and of the integrity check gives the same "Decryption failed.",
so that they cannot be told apart (RFC 9580, section 13.5). The first line of
the exception message names the reason; further lines may follow.

A wrong password can also end in another exception: with the default
settings, a few in a hundred tries give a `LengthException` ("Key of size
... does not fit ...") or "Modification detected.". Malformed input that none
of these checks covers can end in other exceptions or in PHP errors as well,
so code that reads messages from others also catches
`\Throwable` around the whole read:

```php
use OpenPGP\OpenPGP;

try {
    $message = OpenPGP::readEncryptedMessage($armoredMessage);
    $literalMessage = OpenPGP::decrypt($message, [$privateKey]);
} catch (\RuntimeException $e) {
    // Refused: limit, grammar, wrong key, failed integrity check.
    $reason = explode(PHP_EOL, $e->getMessage())[0];
} catch (\Throwable $e) {
    // Refused: other malformed input.
}
```

## Messages encrypted to a post-quantum subkey

A message encrypted to an ML-KEM-768+X25519 subkey (RFC 9980, algorithm 35)
can be decrypted only where PHP has the ML-KEM-768 functions of ext/sodium
(PHP 8.6 or later, built against libsodium 1.0.22 or later). Without them the
subkey is skipped. Unless the message was also encrypted to another subkey that
can be used, decrypting it with a private key then fails with "Decryption
failed." (`OpenPGP::decryptSessionKey()` fails with "Session key decryption
failed."). When such a message is decrypted, the length of the session key is
checked against the symmetric algorithm in the session key packet (RFC 9980,
section 4.3.1).

## Example

[examples/reading-messages-from-others.php](../examples/reading-messages-from-others.php)
sets the limits, builds six messages and reads them:

```
1. A small compressed message
   read 2000 octets
2. 8 MiB that compress to a few kilobytes
   armored size: 33554 octets
   refused: Decompressed data exceeds the limit of 1048576 octets.
3. A compressed packet inside a compressed packet
   refused: Compressed data packets are nested too deeply.
4. A literal data packet after the encrypted data
   refused: Packet LiteralData is out of place in an encrypted message (RFC 9580, section 10.3).
5. The wrong password
   refused: Session key decryption failed.
6. Not a message at all
   refused: malformed message
```

The armored size in line 2 changes a little from run to run.
