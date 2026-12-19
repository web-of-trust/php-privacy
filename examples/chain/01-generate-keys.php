<?php declare(strict_types=1);

/**
 * Station 1: Alice and Bob each generate a key.
 *
 * A key pair has a secret half, which its owner keeps, and a public half,
 * which the owner gives to others. Curve25519 keys are version 6 keys
 * (RFC 9580): an Ed25519 primary key for signing and an X25519 subkey
 * for encryption.
 */

require_once dirname(__DIR__, 2) . "/vendor/autoload.php";

use OpenPGP\OpenPGP;
use OpenPGP\Enum\KeyType;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Generate a key for one person. The passphrase protects the armored
 * secret key; the returned object is already unlocked.
 */
function generateKeyFor(string $userID, string $passphrase): PrivateKeyInterface
{
    return OpenPGP::generateKey([$userID], $passphrase, KeyType::Curve25519);
}

/**
 * Write the secret key out, armored and protected by its passphrase, to
 * keep it.
 */
function exportSecretKey(PrivateKeyInterface $privateKey): string
{
    return $privateKey->armor();
}

/**
 * Read an armored secret key back and unlock it with its passphrase.
 * A key whose primary key holds no secret part is read as well, if a
 * subkey holds one; it can then sign and decrypt with its subkeys.
 */
function unlockKey(string $armored, string $passphrase): PrivateKeyInterface
{
    return OpenPGP::decryptPrivateKey($armored, $passphrase);
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $alice = generateKeyFor("Alice <alice@example.org>", "alice's passphrase");
    $bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");
    echo "Alice: version {$alice->getVersion()} key, "
        . $alice->getFingerprint(true) . PHP_EOL;
    echo "Bob:   version {$bob->getVersion()} key, "
        . $bob->getFingerprint(true) . PHP_EOL;

    $saved = exportSecretKey($alice);
    $again = unlockKey($saved, "alice's passphrase");
    echo "Alice's key saved and unlocked again: "
        . ($again->getFingerprint() === $alice->getFingerprint() ? "same key" : "another key")
        . PHP_EOL;
}
