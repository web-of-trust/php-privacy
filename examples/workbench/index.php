<?php declare(strict_types=1);

/**
 * The workbench: try the Alice and Bob chain in the browser.
 *
 * Start it with: php -S localhost:8000 -t examples/workbench
 * For learning, not for real secrets. The page keeps nothing: keys and
 * passphrases travel in the forms, and nothing is stored on the server.
 *
 * Every tab calls functions of examples/chain. This file calls no
 * function and no method of the library itself; the only method it calls
 * is getMessage() of a caught exception.
 */

require_once dirname(__DIR__) . "/chain/07-reject-broken.php";

const WORKBENCH_TABS = [
    "generate" => "Generate a key",
    "encrypt" => "Encrypt",
    "decrypt" => "Decrypt",
    "sign" => "Sign",
    "verify" => "Verify",
    "view" => "View a key",
];

function escapeHtml(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
}

/**
 * A form is accepted only from this page itself. The browser names where
 * a form comes from; a form sent from another site is refused.
 */
function fromThisPage(array $server): bool
{
    if (isset($server["HTTP_SEC_FETCH_SITE"])) {
        return $server["HTTP_SEC_FETCH_SITE"] === "same-origin";
    }
    return isset($server["HTTP_ORIGIN"], $server["HTTP_HOST"])
        && $server["HTTP_ORIGIN"] === "http://" . $server["HTTP_HOST"];
}

/**
 * A refusal or failure, as one escaped paragraph. Every refusal on this
 * page goes through here.
 */
function refusal(string $text): string
{
    return "<p class=\"refused\">" . escapeHtml($text) . "</p>";
}

/**
 * The rows of describeKey() from the chain as an HTML table.
 */
function keyTable(array $rows): string
{
    $html = "<table>";
    foreach ($rows as [$name, $value]) {
        $html .= "<tr><th>" . escapeHtml($name) . "</th><td><code>"
            . escapeHtml($value) . "</code></td></tr>";
    }
    return $html . "</table>";
}

function textarea(string $name, string $label, string $value = "", bool $readOnly = false): string
{
    return "<label>" . escapeHtml($label) . "<textarea name=\"" . escapeHtml($name)
        . "\" rows=\"8\"" . ($readOnly ? " readonly" : "") . ">"
        . escapeHtml($value) . "</textarea></label>";
}

function field(string $name, string $label, string $value = ""): string
{
    return "<label>" . escapeHtml($label) . "<input name=\"" . escapeHtml($name)
        . "\" value=\"" . escapeHtml($value) . "\"></label>";
}

/**
 * Handle one request to a tab and return the HTML of its panel.
 * $post is empty for a GET request; $server holds the request headers.
 */
function handleTab(string $tab, array $post, array $server): string
{
    $value = static fn (string $name): string => is_string($post[$name] ?? null) ? trim($post[$name]) : "";
    $raw = static fn (string $name): string => is_string($post[$name] ?? null) ? $post[$name] : "";
    $result = "";

    if ($post !== []) {
        if (!fromThisPage($server)) {
            return refusal("Refused: the form was not sent from this page.");
        }
        try {
            switch ($tab) {
                case "generate":
                    $key = generateKeyFor($value("user_id"), $value("passphrase"));
                    $result = keyTable(describeKey($key))
                        . textarea("out_secret", "Your secret key, protected by the passphrase; keep it", exportSecretKey($key), true)
                        . textarea("out", "Your public key, to give to others", publicKeyOf($key), true);
                    break;
                case "encrypt":
                    $result = textarea(
                        "out",
                        "The encrypted message",
                        encryptFor($value("text"), readReceivedKey($value("public_key"))),
                        true,
                    );
                    break;
                case "decrypt":
                    $read = readSafely(
                        $value("message"),
                        unlockKey($value("secret_key"), $value("passphrase")),
                    );
                    $result = $read["text"] !== null
                        ? textarea("out", "The message", $read["text"], true)
                        : refusal("Refused: " . $read["refused"]);
                    break;
                case "sign":
                    $result = textarea(
                        "out",
                        "The detached signature",
                        signDetached(
                            $raw("text"),
                            unlockKey($value("secret_key"), $value("passphrase")),
                        ),
                        true,
                    );
                    break;
                case "verify":
                    $result = verifyDetached(
                        $raw("text"),
                        $value("signature"),
                        readReceivedKey($value("public_key")),
                    )
                        ? "<p class=\"good\">The signature is good.</p>"
                        : refusal("The signature does not verify.");
                    break;
                case "view":
                    $armored = $value("key");
                    $result = keyTable(describeKey(
                        str_contains($armored, "PRIVATE KEY BLOCK")
                            ? unlockKey($armored, $value("passphrase"))
                            : readReceivedKey($armored),
                    ));
                    break;
            }
        } catch (\Throwable $e) {
            $result = refusal(explode(PHP_EOL, $e->getMessage())[0]);
        }
    }

    $secretKey = textarea("secret_key", "Your secret key") . field("passphrase", "Its passphrase");
    $form = match ($tab) {
        "generate" => "<p>A key pair: the secret key stays with you, the public key goes to others.</p>"
            . field("user_id", "Name and email", "Alice <alice@example.org>")
            . field("passphrase", "Passphrase", "alice's passphrase"),
        "encrypt" => "<p>Only the holder of the secret key can read what is encrypted to the public key.</p>"
            . textarea("text", "Text")
            . textarea("public_key", "The recipient's public key"),
        "decrypt" => "<p>Decrypts with your secret key and names the reason when it refuses.</p>"
            . textarea("message", "Encrypted message") . $secretKey,
        "sign" => "<p>A detached signature: the text stays as it is, the signature is separate.</p>"
            . textarea("text", "Text") . $secretKey,
        "verify" => "<p>Checks that the text comes from the owner of the public key and was not changed.</p>"
            . textarea("text", "Text")
            . textarea("signature", "Signature")
            . textarea("public_key", "The signer's public key"),
        "view" => "<p>Shows what a key holds. A secret key needs its passphrase.</p>"
            . textarea("key", "Key")
            . field("passphrase", "Passphrase (secret keys only)"),
    };
    return "<form method=\"post\" action=\"?tab=" . escapeHtml($tab) . "\">" . $form
        . "<button>" . escapeHtml(WORKBENCH_TABS[$tab]) . "</button></form>" . $result;
}

if (realpath($_SERVER["SCRIPT_FILENAME"] ?? "") === __FILE__) {
    $tab = is_string($_GET["tab"] ?? null) && array_key_exists($_GET["tab"], WORKBENCH_TABS) ? $_GET["tab"] : "generate";
    $panel = handleTab($tab, $_SERVER["REQUEST_METHOD"] === "POST" ? $_POST : [], $_SERVER);
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
    header("Cache-Control: no-store");
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PHP Privacy workbench</title>
<style>
body { font-family: sans-serif; max-width: 52rem; margin: 1rem auto; padding: 0 1rem; }
nav a { margin-right: 1rem; }
nav a.active { font-weight: bold; }
label { display: block; margin: .5rem 0; }
textarea, input { display: block; width: 100%; font-family: monospace; }
.refused { color: #a00; }
.good { color: #070; }
th { text-align: left; padding-right: 1rem; }
</style>
</head>
<body>
<h1>PHP Privacy workbench</h1>
<p><strong>For learning, not for real secrets.</strong> Use it on your own machine only; the page stores nothing.</p>
<nav>
<?php foreach (WORKBENCH_TABS as $name => $title): ?>
<a href="?tab=<?= escapeHtml($name) ?>"<?= $name === $tab ? ' class="active"' : "" ?>><?= escapeHtml($title) ?></a>
<?php endforeach; ?>
</nav>
<?= $panel ?>
</body>
</html>
<?php
}
