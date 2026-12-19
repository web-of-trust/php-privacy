<?php declare(strict_types=1);

/**
 * Station 5: Alice signs a file with a detached signature, and Bob checks
 * it.
 *
 * The file stays as it is; the signature is a separate small file. This
 * is how software releases are signed.
 */

require_once __DIR__ . "/04-sign-and-encrypt.php";

use OpenPGP\OpenPGP;
use OpenPGP\Type\KeyInterface;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Make a detached signature over the content of a file.
 */
function signDetached(string $content, PrivateKeyInterface $signer): string
{
    return OpenPGP::signDetached(
        OpenPGP::createLiteralMessage($content),
        [$signer],
    )->armor();
}

/**
 * Check a detached signature over the content of a file.
 */
function verifyDetached(
    string $content,
    string $armoredSignature,
    KeyInterface $signer,
): bool {
    $verifications = OpenPGP::createLiteralMessage($content)->verifyDetached(
        [$signer],
        OpenPGP::readSignature($armoredSignature),
    );
    foreach ($verifications as $verification) {
        if ($verification->isVerified()) {
            return true;
        }
    }
    return false;
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $alice = generateKeyFor("Alice <alice@example.org>", "alice's passphrase");
    $alicePublic = receivePublicKey(publicKeyOf($alice), $alice->getFingerprint(true));

    $file = "release 1.0\n" . random_bytes(64);
    $signature = signDetached($file, $alice);
    echo $signature . PHP_EOL;
    echo "The file as signed: "
        . (verifyDetached($file, $signature, $alicePublic) ? "good" : "bad") . PHP_EOL;
    echo "The file changed:   "
        . (verifyDetached($file . "!", $signature, $alicePublic) ? "good" : "bad") . PHP_EOL;
}
