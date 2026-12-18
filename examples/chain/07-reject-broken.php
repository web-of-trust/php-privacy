<?php declare(strict_types=1);

/**
 * Station 7: Bob refuses a broken message cleanly.
 *
 * A message from others can be damaged on the way or made to harm the
 * reader. When the library refuses a message, it throws a
 * RuntimeException; the first line of its message names the reason. See
 * docs/reading-messages-from-others.md for the limits to set.
 */

require_once __DIR__ . "/06-revoke.php";

use OpenPGP\OpenPGP;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Decrypt a message from others and return either its text or the
 * reason it was refused.
 *
 * @return array{text: ?string, refused: ?string}
 */
function readSafely(string $armored, PrivateKeyInterface $privateKey): array
{
    try {
        return [
            "text" => decryptWith($armored, $privateKey),
            "refused" => null,
        ];
    } catch (\RuntimeException $e) {
        return [
            "text" => null,
            "refused" => explode(PHP_EOL, $e->getMessage())[0],
        ];
    } catch (\Throwable) {
        return ["text" => null, "refused" => "malformed message"];
    }
}

/**
 * Change one octet near the end of the encrypted data, as damage on the
 * way would.
 */
function damage(string $armored): string
{
    $binary = OpenPGP::readEncryptedMessage($armored)->getPacketList()->encode();
    $binary[strlen($binary) - 20] = chr(ord($binary[strlen($binary) - 20]) ^ 0x01);
    return OpenPGP::readEncryptedMessage($binary, false)->armor();
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $bob = generateKeyFor("Bob <bob@example.org>", "bob's passphrase");
    $armored = encryptFor("Hello Bob, this is Alice.", $bob->toPublic());

    $read = readSafely($armored, $bob);
    echo "Intact:  " . ($read["text"] ?? "refused: {$read["refused"]}") . PHP_EOL;
    $read = readSafely(damage($armored), $bob);
    echo "Damaged: " . ($read["text"] ?? "refused: {$read["refused"]}") . PHP_EOL;
    $read = readSafely("Hello Bob, this is not a message.", $bob);
    echo "Not a message: " . ($read["text"] ?? "refused: {$read["refused"]}") . PHP_EOL;
}
