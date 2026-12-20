<?php declare(strict_types=1);

/**
 * Key generation: generate a passphrase and a private key of each type.
 */

require_once dirname(__DIR__) . "/vendor/autoload.php";

use OpenPGP\OpenPGP;
use OpenPGP\Common\Helper;
use OpenPGP\Enum\KeyType;
use OpenPGP\Type\PrivateKeyInterface;

/**
 * Generate a random passphrase.
 */
function generatePassphrase(): string
{
    return Helper::generatePassword();
}

/**
 * Generate a private key of one type, protected by the passphrase.
 *
 * @param string[] $userIDs
 */
function generateKeyOfType(
    array $userIDs,
    string $passphrase,
    KeyType $type,
): PrivateKeyInterface {
    return OpenPGP::generateKey($userIDs, $passphrase, $type);
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $userIDs = [
        "Nguyen Van Nguyen <nguyennv1981@gmail.com>",
        "Nguyen Van Nguyen <nguyennv@iwayvietnam.com>",
    ];
    $passphrase = generatePassphrase();
    echo "Generate passphrase: {$passphrase}" . PHP_EOL;

    $types = [
        "RSA" => KeyType::Rsa,
        "Ecc" => KeyType::Ecc,
        "Curve25519" => KeyType::Curve25519,
        "Curve448" => KeyType::Curve448,
    ];
    foreach ($types as $name => $type) {
        echo "Generate {$name} private key" . PHP_EOL;
        $privateKey = generateKeyOfType($userIDs, $passphrase, $type);
        echo $privateKey->armor() . PHP_EOL;
    }
}
