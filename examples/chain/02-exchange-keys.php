<?php declare(strict_types=1);

/**
 * Station 2: Alice and Bob exchange their public keys.
 *
 * Each sends the public half of the key. The receiver reads it and
 * compares its fingerprint with the one the owner tells them by another
 * way, for example in person or on the phone. Only then does the
 * receiver know whose key it is.
 */

require_once __DIR__ . "/01-generate-keys.php";

use OpenPGP\OpenPGP;
use OpenPGP\Type\KeyInterface;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * The armored public key to give to others. It holds no secret.
 */
function publicKeyOf(PrivateKeyInterface $privateKey): string
{
    return $privateKey->toPublic()->armor();
}

/**
 * Read an armored public key, to look at it before accepting it.
 */
function readReceivedKey(string $armored): KeyInterface
{
    return OpenPGP::readPublicKey($armored);
}

/**
 * What a key holds, as rows of a name and a value: fingerprint, version,
 * algorithm, whether it holds secret key material, whether it is revoked,
 * its user IDs and its subkeys.
 *
 * @return array<int, array{0: string, 1: string}>
 */
function describeKey(KeyInterface $key): array
{
    $rows = [
        ["Fingerprint", $key->getFingerprint(true)],
        ["Version", (string) $key->getVersion()],
        ["Algorithm", $key->getKeyAlgorithm()->name],
        ["Secret key", $key->isPrivate() ? "yes" : "no"],
        ["Revoked", $key->isRevoked() ? "yes" : "no"],
    ];
    foreach ($key->getUsers() as $user) {
        $rows[] = ["User ID", $user->getUserID()];
    }
    foreach ($key->getSubkeys() as $number => $subkey) {
        $rows[] = [
            "Subkey " . ($number + 1),
            $subkey->getKeyAlgorithm()->name . ", " . $subkey->getFingerprint(true),
        ];
    }
    return $rows;
}

/**
 * Read a public key received from someone, and accept it only if its
 * fingerprint is the one its owner told us.
 */
function receivePublicKey(string $armored, string $toldFingerprint): KeyInterface
{
    $publicKey = readReceivedKey($armored);
    if (!hash_equals(strtolower($toldFingerprint), $publicKey->getFingerprint(true))) {
        throw new \RuntimeException("The fingerprint does not match.");
    }
    return $publicKey;
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $alice = generateKeyFor("Alice <alice@example.org>", "alice's passphrase");
    $bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");

    $bobPublic = receivePublicKey(publicKeyOf($bob), $bob->getFingerprint(true));
    echo "Alice has Bob's key:" . PHP_EOL;
    foreach (describeKey($bobPublic) as [$name, $value]) {
        echo "  {$name}: {$value}" . PHP_EOL;
    }

    try {
        receivePublicKey(publicKeyOf($bob), $alice->getFingerprint(true));
    } catch (\RuntimeException $e) {
        echo "A key with another fingerprint is refused: "
            . $e->getMessage() . PHP_EOL;
    }
}
