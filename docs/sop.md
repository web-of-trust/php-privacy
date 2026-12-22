# SOP command line interface

`bin/php-privacy-sop` implements the Stateless OpenPGP command line interface
([draft-dkg-openpgp-stateless-cli-16](https://datatracker.ietf.org/doc/draft-dkg-openpgp-stateless-cli/))
on top of PHP Privacy. Installed with Composer, it is available as
`vendor/bin/php-privacy-sop`. It needs the mbstring extension; without it, `php-privacy-sop` stops
with exit code 1 and says so.

The command used to be `bin/sop`. That name is gone; call
`bin/php-privacy-sop` instead.

A Docker image with all extensions is described in
[docker/sop/README.md](../docker/sop/README.md).

## Invocation

```sh
vendor/bin/php-privacy-sop generate-key "Alice <alice@example.org>" > alice.key
vendor/bin/php-privacy-sop extract-cert < alice.key > alice.cert
echo "Hello" | vendor/bin/php-privacy-sop sign alice.key > hello.sig
echo "Hello" | vendor/bin/php-privacy-sop verify hello.sig alice.cert
echo "Hello" | vendor/bin/php-privacy-sop encrypt alice.cert > hello.asc
vendor/bin/php-privacy-sop decrypt alice.key < hello.asc
```

Data is read from standard input and written to standard output. Keys,
certificates, signatures and passwords are given as file names. Instead of a
file name, `@ENV:NAME` reads an environment variable and `@FD:n` reads a file
descriptor (section 7.1 of the draft). An output given by name (for example
`--verifications-out`) must not exist yet; `@FD:n` is allowed there too.

## Subcommands

| subcommand | options |
|---|---|
| `version` | `--backend`, `--extended`, `--sop-spec`, `--sopv` |
| `list-profiles` | the subcommand, for example `list-profiles generate-key` |
| `generate-key` | `--profile`, `--with-key-password`, `--signing-only`, `--no-armor`, user IDs (none only with `rfc9580`) |
| `extract-cert` | `--no-armor` |
| `sign` | `--as=binary\|text`, `--with-key-password`, `--micalg-out`, `--no-armor` |
| `verify` | `--not-before`, `--not-after`, `--with-key`, `--with-key-password` |
| `encrypt` | `--as=binary\|text`, `--with-password`, `--sign-with`, `--with-key-password`, `--profile`, `--no-armor` |
| `decrypt` | `--with-password`, `--with-key-password`, `--with-session-key`, `--session-key-out`, `--verify-with`, `--verifications-out`, `--verify-not-before`, `--verify-not-after` |
| `inline-sign` | `--as=binary\|text\|clearsigned`, `--with-key-password`, `--no-armor` |
| `inline-verify` | `--not-before`, `--not-after`, `--verifications-out`, `--with-key`, `--with-key-password` |
| `armor` | `--label` (accepted, the label comes from the data) |
| `dearmor` | |

Any other subcommand exits with UNSUPPORTED_SUBCOMMAND (69), an unknown option
with UNSUPPORTED_OPTION (37).

Notes on the subcommands:

- `version` shows the version of PHP Privacy as recorded by Composer.
  `--extended` adds the versions of PHP, libsodium and OpenSSL, and whether
  Argon2 runs over FFI.
- If the FFI extension can load libargon2 (`Config::getArgon2FfiLibrary()`),
  `bin/php-privacy-sop` computes Argon2 with it (`Config::setArgon2Ffi()`). Only that way
  takes every Argon2 salt, also one with a zero octet, with a parallelism
  above one.
- `generate-key` offers two profiles: `rfc4880` (the default; EdDSA and ECDH
  over Curve25519, v4 key) and `rfc9580` (Ed25519 and X25519, v6 key). A key
  without a user ID is a v6 key, so it needs `rfc9580` (RFC 9580, section
  10.1.1). User IDs must be UTF-8 text.
- `encrypt` offers two profiles: `rfc4880` (the default; SEIPD v2 only if
  every certificate supports it, SKESK v4 for passwords) and `rfc9580` (also
  SKESK v6 and SEIPD v2 for data encrypted only with a password).
- A KEYS or CERTS input may hold several keys, also as several armored blocks.
- `verify` checks each signature packet on its own: a text signature over the
  data with line endings converted to CR LF, a binary signature over the bytes
  as given. Without `--not-after`, signatures made after the current time do
  not count.
- `verify` and `inline-verify` also check against the keys given with
  `--with-key`, by their public parts, as if they were given as CERTS. The
  keys are not unlocked; `--with-key-password` is accepted and not needed.
  Packets of a non-critical type that PHP Privacy does not know, such as a
  persistent symmetric key at the start of a key bundle, are ignored (section
  4.3).
- Passwords for `encrypt` are used without trailing whitespace (section 5.4.3).
  `decrypt` tries each password on its own, as given and without trailing
  whitespace (section 5.4.4); the same holds for key passwords (section 11.8.2).
- `encrypt --session-key-out` is not supported.
- `decrypt --verifications-out` and `--verify-with` go together; one without
  the other exits with INCOMPLETE_VERIFICATION (23).
- `armor` and `dearmor` read the packet frame only, packet header and length
  (sections 5.5.1 and 5.5.2). They also work on packets that PHP Privacy itself
  cannot read. The kind of armor comes from the first packet; signature packets
  followed by another packet are armored as a message.

## Exit codes

The exit codes follow section 8 of the draft. `bin/php-privacy-sop` uses these:

| code | name | when |
|---|---|---|
| 0 | OK | success |
| 1 | UNSPECIFIED_FAILURE | mbstring or the Composer autoloader missing, encryption failed |
| 3 | NO_SIGNATURE | no valid signature (`verify`, `inline-verify`) |
| 17 | CERT_CANNOT_ENCRYPT | a CERTS input holds no certificate that can encrypt (revoked, expired or without an encryption key); unusable certificates of a bundle are skipped |
| 19 | MISSING_ARG | a required argument is missing |
| 23 | INCOMPLETE_VERIFICATION | `--verifications-out` without `--verify-with`, or the other way round |
| 29 | CANNOT_DECRYPT | no key, password or session key decrypts the message |
| 31 | PASSWORD_NOT_HUMAN_READABLE | a password is not UTF-8 |
| 37 | UNSUPPORTED_OPTION | unknown option or unsupported value |
| 41 | BAD_DATA | input is not what the subcommand expects |
| 53 | EXPECTED_TEXT | text input or a user ID is not UTF-8 |
| 59 | OUTPUT_EXISTS | an output file exists already |
| 61 | MISSING_INPUT | an input file or environment variable is missing |
| 67 | KEY_IS_PROTECTED | a key is locked and no password unlocks it |
| 69 | UNSUPPORTED_SUBCOMMAND | unknown subcommand |
| 71 | UNSUPPORTED_SPECIAL_PREFIX | unknown `@` prefix, or `@ENV:` used for an output |
| 79 | KEY_CANNOT_SIGN | a key cannot sign |
| 83 | INCOMPATIBLE_OPTIONS | `inline-sign --as=clearsigned` with `--no-armor` |
| 89 | UNSUPPORTED_PROFILE | unknown profile |

## Warnings

`sign`, `inline-sign`, `encrypt`, `verify`, `inline-verify` and `decrypt`
write a warning to standard error when they use an RSA key of fewer than 3072
bits, or a key bound by such a primary key (RFC 9580, section 12.4):

```
sop: warning: RSA key 52305741FDBE9B85 has 2048 bits, fewer than 3072 (RFC 9580, section 12.4)
```

The operation itself goes ahead, and each key is named once.

`decrypt` also warns when the data is encrypted with IDEA, TripleDES or CAST5,
which RFC 9580 (section 9.3) keeps only for reading old data:

```
sop: warning: the message is encrypted with CAST5, a legacy algorithm (RFC 9580, section 9.3)
```

## The OpenPGP interoperability test suite

The [OpenPGP interoperability test suite](https://gitlab.com/sequoia-pgp/openpgp-interoperability-test-suite)
runs SOP implementations against each other. `bin/php-privacy-sop` implements the
subcommands the suite uses. To include PHP Privacy in a local run, add a
driver with the path to an executable `bin/php-privacy-sop` to the configuration of the
suite:

```json
{ "drivers": [ { "path": "/path/to/php-privacy/bin/php-privacy-sop" } ] }
```

The suite passes inputs as file names, often from a process substitution
(`/dev/fd/...`). A driver that runs the Docker image must therefore make these
inputs visible inside the container; running `bin/php-privacy-sop` directly avoids that.
