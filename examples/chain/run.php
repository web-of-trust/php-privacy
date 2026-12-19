<?php declare(strict_types=1);

/**
 * Alice and Bob: the whole chain, station by station.
 *
 * Run it with: php examples/chain/run.php
 * Each station is also a script of its own, for example
 * php examples/chain/03-encrypt-decrypt.php
 */

require_once __DIR__ . "/07-reject-broken.php";

echo "1. Alice and Bob generate their keys" . PHP_EOL;
$alice = generateKeyFor("Alice <alice@example.org>", "alice's passphrase");
$bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");
echo "   Alice: " . $alice->getFingerprint(true) . PHP_EOL;
echo "   Bob:   " . $bob->getFingerprint(true) . PHP_EOL;

echo "2. They exchange public keys and compare fingerprints" . PHP_EOL;
$alicePublic = receivePublicKey(publicKeyOf($alice), $alice->getFingerprint(true));
$bobPublic = receivePublicKey(publicKeyOf($bob), $bob->getFingerprint(true));
echo "   both keys accepted" . PHP_EOL;

echo "3. Alice encrypts to Bob, Bob decrypts" . PHP_EOL;
$message = encryptFor("Hello Bob, this is Alice.", $bobPublic);
echo "   Bob reads: " . decryptWith($message, $bob) . PHP_EOL;

echo "4. Alice signs and encrypts, Bob decrypts and verifies" . PHP_EOL;
$read = decryptAndVerify(
    signAndEncrypt("Meet me at noon. Alice", $alice, $bobPublic),
    $bob,
    $alicePublic,
);
echo "   Bob reads: {$read["text"]}" . PHP_EOL;
echo "   signed by Alice: " . ($read["verified"] ? "yes" : "no") . PHP_EOL;

echo "5. Alice signs a file, Bob checks the detached signature" . PHP_EOL;
$file = "release 1.0" . PHP_EOL;
$signature = signDetached($file, $alice);
echo "   the file as signed: "
    . (verifyDetached($file, $signature, $alicePublic) ? "good" : "bad") . PHP_EOL;
echo "   the file changed:   "
    . (verifyDetached($file . "!", $signature, $alicePublic) ? "good" : "bad") . PHP_EOL;

echo "6. Bob revokes his key, Alice stops encrypting to it" . PHP_EOL;
$bobRevoked = receivePublicKey(revoke($bob, "Bob uses a new key."), $bob->getFingerprint(true));
try {
    encryptFor("Hello Bob", $bobRevoked);
    echo "   Alice could still encrypt to it" . PHP_EOL;
} catch (\InvalidArgumentException $e) {
    echo "   refused: " . $e->getMessage() . PHP_EOL;
}

echo "7. Bob refuses a damaged message" . PHP_EOL;
$read = readSafely(damage($message), $bob);
echo "   " . ($read["text"] ?? "refused: {$read["refused"]}") . PHP_EOL;
