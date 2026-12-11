# Docker image for `bin/php-privacy-sop`

The image runs `bin/php-privacy-sop`, the SOP command line interface of PHP Privacy, with
all extensions it uses. Subcommands, options, exit codes and warnings are
described in [docs/sop.md](../../docs/sop.md).

## What the image contains

- The official `php:cli` image as the base.
- The sodium extension with ML-KEM. If the sodium extension of the base image
  lacks ML-KEM, libsodium 1.0.22 is downloaded, checked against its SHA-256
  and built, and the sodium extension is rebuilt against it. Once the base
  image provides ML-KEM, this step is skipped. The build stops if ML-KEM is
  not available afterwards.
- The extensions mbstring and gmp, which `php:cli` does not ship, and the
  `argon2` program for Argon2 with more than one lane.
- This source tree, installed with Composer without the development
  dependencies.

## Build

From the root of a git checkout, so that Composer can tell the version:

```sh
docker build -f docker/sop/Dockerfile -t php-privacy-sop .
```

The libsodium source can be replaced with the build arguments
`LIBSODIUM_URL` and `LIBSODIUM_SHA256`.

## Run

```sh
docker run --rm -i php-privacy-sop version --extended
docker run --rm -i php-privacy-sop generate-key "Alice <alice@example.org>" > alice.key
docker run --rm -i php-privacy-sop extract-cert < alice.key > alice.cert
echo "Hello" | docker run --rm -i -v "$PWD:/work" -w /work php-privacy-sop encrypt alice.cert
```

Input and output on standard streams need no further setup. Files given as
arguments must be visible inside the container, for example with a mounted
working directory as in the last line.
