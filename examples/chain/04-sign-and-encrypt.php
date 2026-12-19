<?php declare(strict_types=1);

/**
 * Station 4: Alice signs and encrypts in one step, Bob decrypts and
 * verifies.
 *
 * The signature tells Bob that the message comes from Alice and was not
 * changed. Bob checks it with Alice's public key.
 */

require_once __DIR__ . "/03-encrypt-decrypt.php";

use OpenPGP\OpenPGP;
use OpenPGP\Type\KeyInterface;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Sign a text with the sender's secret key and encrypt it to the
 * recipient's public key.
 */
function signAndEncrypt(
    string $text,
    PrivateKeyInterface $sender,
    KeyInterface $recipient,
): string {
    return OpenPGP::encrypt(
        OpenPGP::createLiteralMessage($text),
        [$recipient],
        signingKeys: [$sender],
    )->armor();
}

/**
 * Decrypt a message and check its signature against the sender's public
 * key. Returns the text and whether the signature is good.
 *
 * @return array{text: string, verified: bool}
 */
function decryptAndVerify(
    string $armored,
    PrivateKeyInterface $recipient,
    KeyInterface $sender,
): array {
    $message = OpenPGP::decryptMessage($armored, [$recipient]);
    $verified = false;
    foreach ($message->verify([$sender]) as $verification) {
        $verified = $verified || $verification->isVerified();
    }
    return [
        "text" => $message->getLiteralData()->getData(),
        "verified" => $verified,
    ];
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $alice = generateKeyFor("Alice <alice@example.org>", "alice's passphrase");
    $bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");
    $alicePublic = receivePublicKey(publicKeyOf($alice), $alice->getFingerprint(true));
    $bobPublic = receivePublicKey(publicKeyOf($bob), $bob->getFingerprint(true));

    $armored = signAndEncrypt("Meet me at noon. Alice", $alice, $bobPublic);
    $read = decryptAndVerify($armored, $bob, $alicePublic);
    echo "Bob reads: {$read["text"]}" . PHP_EOL;
    echo "Signed by Alice: " . ($read["verified"] ? "yes" : "no") . PHP_EOL;

    $read = decryptAndVerify($armored, $bob, $bobPublic);
    echo "Signed by Bob: " . ($read["verified"] ? "yes" : "no") . PHP_EOL;
}
