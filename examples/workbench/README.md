Workbench
=========

A small page to try the [Alice and Bob chain](../../docs/alice-and-bob.md)
in the browser. Start it from the root of the project with:

```
php -S localhost:8000 -t examples/workbench
```

and open http://localhost:8000.

**For learning, not for real secrets.** The page stores nothing: keys and
passphrases travel in the forms, so copy the generated secret key and paste
it where a tab asks for it. Use the workbench only on your own machine, with
the built-in server bound to localhost.

Six tabs, each calling functions of [examples/chain](../chain):

| Tab | Functions |
|---|---|
| Generate a key | `generateKeyFor()`, `describeKey()`, `exportSecretKey()`, `publicKeyOf()` |
| Encrypt | `readReceivedKey()`, `encryptFor()` |
| Decrypt | `unlockKey()`, `readSafely()` |
| Sign | `unlockKey()`, `signDetached()` |
| Verify | `readReceivedKey()`, `verifyDetached()` |
| View a key | `readReceivedKey()`, or `unlockKey()` for a secret key; `describeKey()` |

The page uses no framework and no JavaScript. Every output goes through
`htmlspecialchars()`, and a form sent from another site is refused
(`Sec-Fetch-Site`, or `Origin` where the browser sends no `Sec-Fetch-Site`).
`index.php` calls no function and no method of the library itself; the
only method it calls is `getMessage()` of a caught exception.
`tests/Examples/WorkbenchTest.php` checks that, checks the escaping of
markup and the refusal of forms from another site, and drives every tab
once.
