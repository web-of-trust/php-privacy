<?php declare(strict_types=1);

namespace OpenPGP\Tests\Examples;

use OpenPGP\Tests\OpenPGPTestCase;

require_once dirname(__DIR__, 2) . "/examples/workbench/index.php";

/**
 * Drives every tab of examples/workbench once.
 */
class WorkbenchTest extends OpenPGPTestCase
{
    private const WORKBENCH = __DIR__ . "/../../examples/workbench/index.php";

    private const SAME_ORIGIN = ["HTTP_SEC_FETCH_SITE" => "same-origin"];

    private function post(string $tab, array $fields): string
    {
        return handleTab($tab, $fields, self::SAME_ORIGIN);
    }

    private static function field(string $name, string $html): string
    {
        preg_match('/name="' . $name . '" rows="8" readonly>(.*?)<\/textarea>/s', $html, $match);
        return htmlspecialchars_decode($match[1] ?? "", ENT_QUOTES);
    }

    private static function out(string $html): string
    {
        self::assertMatchesRegularExpression('/name="out"/', $html);
        preg_match('/name="out" rows="8" readonly>(.*?)<\/textarea>/s', $html, $match);
        return htmlspecialchars_decode($match[1], ENT_QUOTES);
    }

    /**
     * The workbench holds no call to the library of its own; every call
     * goes through a function of examples/chain.
     */
    public function testNoCallToTheLibraryOfItsOwn(): void
    {
        $this->assertStringNotContainsString("OpenPGP::", file_get_contents(self::WORKBENCH));
        // Counter-witness: the same search finds the calls in the chain.
        $this->assertStringContainsString(
            "OpenPGP::",
            file_get_contents(dirname(self::WORKBENCH, 2) . "/chain/03-encrypt-decrypt.php"),
        );
    }

    /**
     * Every method of a library object is called in the chain: the page
     * itself calls no method but getMessage() of a caught exception.
     */
    public function testNoMethodOfTheLibraryCalledInThePage(): void
    {
        preg_match_all('/->([A-Za-z_]+)\(/', file_get_contents(self::WORKBENCH), $calls);
        $this->assertSame(["getMessage"], array_values(array_unique($calls[1])));
        // Counter-witness: the same search finds the methods in the chain.
        preg_match_all('/->([A-Za-z_]+)\(/', file_get_contents(dirname(self::WORKBENCH, 2) . "/chain/02-exchange-keys.php"), $chain);
        $this->assertContains("getFingerprint", $chain[1]);
    }

    /**
     * Markup in a user ID, in a default value and in a refusal comes out
     * escaped, and every refusal goes through refusal().
     */
    public function testMarkupIsEscaped(): void
    {
        $html = $this->post("generate", ["user_id" => "Mallory <b>bold</b> <m@example.org>", "passphrase" => "m"]);
        $this->assertStringContainsString("Mallory &lt;b&gt;bold&lt;/b&gt;", $html);
        $this->assertStringNotContainsString("<b>bold", $html);

        $form = handleTab("generate", [], []);
        $this->assertStringContainsString('value="Alice &lt;alice@example.org&gt;"', $form);
        $this->assertStringNotContainsString("<alice@example.org>", $form);

        $this->assertSame('<p class="refused">&lt;b&gt;no&lt;/b&gt;</p>', refusal("<b>no</b>"));
        $source = file_get_contents(self::WORKBENCH);
        $this->assertSame(1, substr_count($source, 'class=\"refused\"'));
        // Counter-witness: the refusals of the tabs are there, through refusal().
        $this->assertGreaterThanOrEqual(4, substr_count($source, "refusal("));
    }

    public function testEveryTab(): void
    {
        $this->assertSame(
            ["generate", "encrypt", "decrypt", "sign", "verify", "view"],
            array_keys(WORKBENCH_TABS),
        );
        foreach (array_keys(WORKBENCH_TABS) as $tab) {
            $this->assertStringContainsString("<form", handleTab($tab, [], []));
        }

        $html = $this->post("generate", ["user_id" => "Alice <alice@example.org>", "passphrase" => "alice"]);
        $publicKey = self::out($html);
        $secretKey = self::field("out_secret", $html);
        $this->assertStringContainsString("PRIVATE KEY BLOCK", $secretKey);
        $mine = ["secret_key" => $secretKey, "passphrase" => "alice"];
        $this->assertStringContainsString("PUBLIC KEY BLOCK", $publicKey);
        $this->assertStringContainsString("<th>Version</th><td><code>6</code>", $html);

        $message = self::out($this->post("encrypt", ["text" => "Hello <b>", "public_key" => $publicKey]));
        $html = $this->post("decrypt", ["message" => $message, ...$mine]);
        $this->assertSame("Hello <b>", self::out($html));
        $this->assertStringNotContainsString("Hello <b>", $html);

        $this->assertStringContainsString(
            "Refused: malformed message",
            $this->post("decrypt", ["message" => "not a message", ...$mine]),
        );

        $signature = self::out($this->post("sign", ["text" => "release 1.0", ...$mine]));
        $this->assertStringContainsString(
            "The signature is good.",
            $this->post("verify", ["text" => "release 1.0", "signature" => $signature, "public_key" => $publicKey]),
        );
        $this->assertStringContainsString(
            "The signature does not verify.",
            $this->post("verify", ["text" => "release 1.1", "signature" => $signature, "public_key" => $publicKey]),
        );

        $html = $this->post("view", ["key" => $publicKey]);
        $this->assertStringContainsString("<th>Secret key</th><td><code>no</code>", $html);
        $this->assertStringContainsString("<th>Subkey 1</th>", $html);
        $html = $this->post("view", ["key" => $secretKey, "passphrase" => "alice"]);
        $this->assertStringContainsString("<th>Secret key</th><td><code>yes</code>", $html);
    }

    public function testFormFromAnotherSiteIsRefused(): void
    {
        $fields = ["user_id" => "Mallory <m@example.org>", "passphrase" => "m"];
        foreach ([
            ["HTTP_SEC_FETCH_SITE" => "cross-site"],
            ["HTTP_SEC_FETCH_SITE" => "same-site"],
            ["HTTP_SEC_FETCH_SITE" => "none"],
            ["HTTP_ORIGIN" => "http://evil.example", "HTTP_HOST" => "localhost:8000"],
            [],
        ] as $server) {
            $html = handleTab("generate", $fields, $server);
            $this->assertStringContainsString("not sent from this page", $html);
            $this->assertStringNotContainsString("PUBLIC KEY", $html);
        }
        // Counter-witness: the same form from the page itself is accepted.
        $html = handleTab(
            "generate",
            $fields,
            ["HTTP_ORIGIN" => "http://localhost:8000", "HTTP_HOST" => "localhost:8000"],
        );
        $this->assertStringContainsString("PUBLIC KEY", $html);
    }
}
