<?php declare(strict_types=1);

/**
 * Station 3: Alice encrypts a message to Bob, and Bob decrypts it.
 *
 * Alice needs only Bob's public key. Only Bob's secret key can decrypt
 * the message.
 */

require_once __DIR__ . "/02-exchange-keys.php";

use OpenPGP\OpenPGP;
use OpenPGP\Type\KeyInterface;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Encrypt a text to a recipient's public key.
 */
function encryptFor(string $text, KeyInterface $recipient): string
{
    return OpenPGP::encrypt(
        OpenPGP::createLiteralMessage($text),
        [$recipient],
    )->armor();
}

/**
 * Decrypt a message with one's own secret key.
 */
function decryptWith(string $armored, PrivateKeyInterface $privateKey): string
{
    return OpenPGP::decryptMessage($armored, [$privateKey])
        ->getLiteralData()
        ->getData();
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $alice = generateKeyFor("Alice <alice@example.org>", "alice's passphrase");
    $bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");
    $bobPublic = receivePublicKey(publicKeyOf($bob), $bob->getFingerprint(true));

    $armored = encryptFor("Hello Bob, this is Alice.", $bobPublic);
    echo $armored . PHP_EOL;
    echo "Bob reads: " . decryptWith($armored, $bob) . PHP_EOL;

    try {
        decryptWith($armored, $alice);
    } catch (\RuntimeException $e) {
        echo "Alice's key cannot read it: " . $e->getMessage() . PHP_EOL;
    }
}
