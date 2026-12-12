# Tyler Captcha for PHP

[![CI](https://github.com/tylercaptcha/integrations/actions/workflows/ci.yml/badge.svg)](https://github.com/tylercaptcha/integrations/actions/workflows/ci.yml) [![Packagist](https://raw.githubusercontent.com/tylercaptcha/integrations/main/.github/badges/php-version.svg)](https://packagist.org/packages/tylercaptcha/tyler-captcha) [![PHP tested](https://raw.githubusercontent.com/tylercaptcha/integrations/main/.github/badges/php-tested.svg)](https://github.com/tylercaptcha/integrations/actions/workflows/ci.yml) [![License: MIT](https://raw.githubusercontent.com/tylercaptcha/integrations/main/.github/badges/license-mit.svg)](https://github.com/tylercaptcha/integrations/blob/main/php/LICENSE)

Server-side verification for [Tyler Captcha](https://tylercaptcha.com/), the invisible captcha. PHP 7.4 or later,
no dependency.

```bash
composer require tylercaptcha/tyler-captcha
```

## Verify a form

The page loads the script and marks the form (see the [integration guide](https://tylercaptcha.com/docs/)):

```html
<script src="https://js.tylercaptcha.com/v1/api.js" data-sitekey="tk_pub_…" async></script>
<form method="post" action="/contact" data-tyler data-tyler-action="contact">…</form>
```

Keep `async`: with `defer`, the page's other scripts would wait for Tyler's. Page code that calls `window.tyler`
goes through `tylerReady()`, from the [integration guide](https://tylercaptcha.com/en/docs/): the script may not have
arrived yet.

On the server:

```php
use TylerCaptcha\Client;
use TylerCaptcha\Request;

$tyler = new Client(getenv('TYLER_SECRET'));

$verdict = $tyler->verify(Request::token(), 'contact', ['subject' => $_POST['email'] ?? null]);
if (!$verdict->isAllowed()) {
    http_response_code(403);
    exit('Your submission could not be verified, please try again.');
}
// … handle the form
```

`Request::token()` reads the `tyler_token` field, or the `X-Tyler-Token` header for requests sent in JavaScript.
The second argument is the form's `data-tyler-action`: always pass it, its settings in the console apply.

## What the client decides for you

| Situation | Verdict |
|---|---|
| Tyler says `allow`, `challenge` or `block` | That decision |
| No token, malformed token, or a token Tyler refuses (replayed, expired, from another site) | `block`, or `allow` with `'strict' => false` |
| Tyler unreachable, slow (3 s), or answering with an error | `allow`: a captcha outage must not take your site down. `isUnavailable()` is true, and the incident is logged |
| Monthly quota of the plan used up | `allow`, unchecked. `isQuotaExceeded()` is true, and the incident is logged |

`'strict' => false` is for the observation phase: nothing is refused until you turn protection on in the console.

Never show the visitor why they were refused: the same neutral message for every refusal. `reasons()`, `score()`
and `wouldAction()` are for your logs only.

## The refusal message

A refused visitor needs a way out. `$verdict->reference()` is the reference of the visit (8 characters, null without
a token): the only field you may show them. They quote it when contacting you, and you find the visit with it in the
console (Visits). The client builds the message for you:

```php
$tyler = new Client(getenv('TYLER_SECRET'), ['site_key' => 'tk_pub_…', 'contact_url' => '/contact', 'lang' => 'fr']);

echo $tyler->refusalHtml($verdict);   // escaped <p class="tyler-refusal">: message, reference, contact link, help link
$tyler->refusalText($verdict);        // the same in plain text (flash message, e-mail)
$tyler->refusal($verdict);            // ['error' => 'refused', 'reference' => …, 'contact' => …, 'help' => …], for JSON
$tyler->helpUrl($verdict->reference());
```

The help page (`https://tylercaptcha.com/blocked/` in French, `/en/blocked/` otherwise) tells the visitor what to try
and sends them back to you, never to Tyler Captcha; with `site_key`, it shows the contact page set in the console for
your site. The reference and the key are in the fragment of the address, which the browser does not send. Languages:
`en`, `fr`, `de`, `es` (option `lang`, or the second argument of each method).

## The challenge

Usually there is nothing to do: when Tyler already hesitates as the visitor sends the form, the script opens the
challenge right away, before anything is sent, and the proof travels with the token. Your server gets `allow`. If
the visitor closes the challenge, nothing is sent.

Rarely, the doubt only appears when your server verifies the token (it sent `subject` or `account`, for example).
Then offer the one-click challenge instead of refusing:

- **Requests sent with `window.tyler.fetch()`**: answer HTTP 409 with `{"challenge": true}`. The script opens the
  challenge, then sends the request again with a proof in the `X-Tyler-Challenge` header.
- **HTML forms**: show the form again, with its values and the `data-tyler-challenge` attribute on the `<form>`. On
  the next submission, the script opens the challenge first, then sends the form with a `challenge_token` field.

`Request::challengeToken()` reads the proof, from either:

```php
$verdict = $tyler->verify(Request::token(), 'contact', ['challenge_token' => Request::challengeToken()]);
if ($verdict->needsChallenge()) {      // sent with window.tyler.fetch(); a form: show it again instead
    http_response_code(409);
    header('Content-Type: application/json');
    exit('{"challenge": true}');
}
```

## Logins and accounts

Tell Tyler which account each request is about, and whether a login succeeded: it then sees account farms and
credential stuffing. The site key is needed for these calls.

```php
$tyler = new Client(getenv('TYLER_SECRET'), ['site_key' => 'tk_pub_…']);

$user = find_user($_POST['login']);                          // your code; null if unknown
$account = Client::account($user ? (string) $user->id : null, $_POST['login']);

$verdict = $tyler->verify(Request::token(), 'signin', ['account' => $account]);
if ($verdict->isBlocked()) { http_response_code(403); exit; }

$ok = $user !== null && password_verify($_POST['password'], $user->hash);
if ($verdict->ref() !== null) {
    $tyler->loginResult($verdict->ref(), $ok, $account);     // every attempt, successful or not
}
```

`Client::account()` gives the internal id of an existing account, otherwise a hash of the identifier typed: the
identifier itself never leaves your server. When an account is deleted: `$tyler->forgetAccount($account)`.

## Options

```php
new Client($secret, [
    'site_key'  => 'tk_pub_…',       // for loginResult(), forgetAccount(), checkKeys(); in helpUrl()
    'contact_url' => '/contact',     // your contact page (https://… or a path), in the refusal message
    'lang'      => 'en',             // language of the refusal message: en, fr, de, es
    'strict'    => true,             // false: a missing or refused token is let through (observation)
    'timeout'   => 3.0,              // seconds, past which the request is let through
    'transport' => $transport,       // see below
    'logger'    => function (string $level, string $message) { /* … */ },   // error_log() by default
]);
```

`$tyler->checkKeys()` tells whether the site key and the secret are a valid pair, without recording anything: for a
settings page or a deployment check. In pre-production, use the test key `tk_test_…` with a test secret
`tk_sec_test_…`: it never blocks. The two pairs do not mix.

## Transports

The client uses curl when the extension is loaded, otherwise PHP's own streams (they only need openssl and
`allow_url_fopen`). To go through your framework's HTTP layer:

- **PSR-18** (Guzzle, Symfony HttpClient…): `new Psr18Transport($client, $requestFactory, $streamFactory)`. Set a
  short timeout on that client (3 s): PSR-18 has none, and a hung call would hold your visitor's request. This is
  why the client never picks a PSR-18 client on its own.
- **Anything else**: `new CallableTransport(function (string $url, string $json, float $timeout) { … })`, returning
  `[status, body]`, or `null` when no answer came. The class comment shows WordPress's `wp_remote_post`.

## Tests

```bash
php tests/run.php
php tests/run.php https://api.tylercaptcha.com tk_pub_… tk_sec_…    # also the transports, against Tyler
```

## Source

This package is developed in [tylercaptcha/integrations](https://github.com/tylercaptcha/integrations) (folder
`php/`). The `tyler-captcha-php` repository is a read-only copy for Packagist: open issues and pull requests in
`integrations`.
