<?php declare(strict_types=1);

/**
 * Station 6: Bob revokes his key, and Alice stops encrypting to it.
 *
 * A revocation is a signature by which the owner says: do not use this
 * key any more, for example because the secret key was lost. Bob gives
 * the revoked public key to the others like any other public key.
 */

require_once __DIR__ . "/05-detached-signature.php";

use OpenPGP\OpenPGP;
use OpenPGP\Enum\RevocationReasonTag;
use OpenPGP\Type\KeyInterface;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Revoke one's own key and return the revoked public key to publish.
 */
function revoke(PrivateKeyInterface $privateKey, string $reason): string
{
    return OpenPGP::revokeKey(
        $privateKey,
        $privateKey->toPublic(),
        $reason,
        RevocationReasonTag::KeyRetired,
    )->armor();
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");

    $revoked = receivePublicKey(
        revoke($bob, "Bob uses a new key."),
        $bob->getFingerprint(true),
    );
    echo "Bob's key is revoked: " . ($revoked->isRevoked() ? "yes" : "no") . PHP_EOL;

    try {
        encryptFor("Hello Bob", $revoked);
        echo "Alice could still encrypt to it." . PHP_EOL;
    } catch (\InvalidArgumentException $e) {
        echo "Alice cannot encrypt to it: " . $e->getMessage() . PHP_EOL;
    }
}
