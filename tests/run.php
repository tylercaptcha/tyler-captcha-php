<?php
// Tests without a framework: php tests/run.php [tyler_url site_key secret]
// With the three arguments, the built-in transports are also tried against a running Tyler.
declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    if (strpos($class, 'TylerCaptcha\\') === 0) {
        require __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, 13)) . '.php';
    }
});

use TylerCaptcha\Client;
use TylerCaptcha\ConfigurationException;
use TylerCaptcha\Request;
use TylerCaptcha\Transport\CallableTransport;
use TylerCaptcha\Transport\CurlTransport;
use TylerCaptcha\Transport\StreamTransport;

$failed = 0;
function check(string $name, bool $ok): void
{
    global $failed;
    echo ($ok ? 'ok   ' : 'FAIL ') . $name . "\n";
    $failed += $ok ? 0 : 1;
}

/** A client whose transport answers $status/$body, and records what it sent. */
function fake(int $status, $body, array $options = [], ?array &$sent = null): Client
{
    $sent = [];
    $transport = new CallableTransport(function (string $url, string $json) use ($status, $body, &$sent) {
        $sent[] = ['url' => $url, 'body' => json_decode($json, true)];
        if ($body instanceof Throwable) {
            throw $body;
        }
        return $status === 0 ? null : [$status, is_string($body) ? $body : json_encode($body)];
    });
    return new Client('tk_sec_x', $options + ['site_key' => 'tk_pub_x', 'transport' => $transport,
                                             'logger' => function () {}]);
}

$T = 'eyJhIjoxfQ.c2ln';
$ok = ['success' => true, 'action' => 'allow', 'mode' => 'enforce', 'decision' => 'standard', 'ref' => 'R'];

// Decisions
$v = fake(200, $ok)->verify($T, 'contact');
check('allow', $v->isAllowed() && $v->isEnforced() === true && $v->ref() === 'R' && !$v->isUnavailable());
$v = fake(200, ['action' => 'challenge'] + $ok)->verify($T, 'contact');
check('challenge', $v->needsChallenge() && !$v->isAllowed());
$v = fake(200, ['action' => 'block'] + $ok)->verify($T, 'contact');
check('block', $v->isBlocked());
$v = fake(200, ['action' => 'something_new'] + $ok)->verify($T, 'contact');
check('unknown action: allowed', $v->isAllowed());
$v = fake(200, ['success' => true, 'action' => 'allow', 'status' => 'quota_exceeded', 'mode' => 'enforce'])->verify($T, 'contact');
check('quota exceeded: allowed and flagged', $v->isAllowed() && $v->isQuotaExceeded());
$v = fake(200, ['mode' => 'observe', 'would_action' => 'block'] + $ok)->verify($T, 'contact');
check('observe: not enforced, wouldAction for logs', $v->isAllowed() && $v->isEnforced() === false && $v->wouldAction() === 'block');
$v = fake(200, ['test' => true] + $ok)->verify($T, 'contact');
check('test key: not enforced', $v->isTest() && $v->isEnforced() === false);

// Refused tokens, strict and not
foreach (['token_already_used', 'invalid_or_expired_token', 'wrong_secret_kind'] as $error) {
    $v = fake(200, ['success' => false, 'error' => $error])->verify($T, 'contact');
    check("$error: refused", $v->isBlocked() && $v->error() === $error && !$v->isUnavailable());
}
$v = fake(200, ['success' => false, 'error' => 'token_already_used'], ['strict' => false])->verify($T, 'contact');
check('strict off: refused token let through', $v->isAllowed() && $v->error() === 'token_already_used');

// What the visitor sends never reaches Tyler malformed, and never becomes an outage
foreach (['' => '', 'null' => null, 'not a token' => 'abc', 'non-ASCII' => "a.\xc3\xa9", 'invalid UTF-8' => "a.\xff",
          'too long' => str_repeat('a', 5000) . '.b'] as $name => $token) {
    $client = fake(200, $ok, [], $sent);
    $v = $client->verify($token, 'contact');
    check("token $name: refused without calling Tyler", $v->isBlocked() && $v->error() === 'missing_token' && $sent === []);
}
$client = fake(200, $ok, [], $sent);
$client->verify($T, 'signup', ['subject' => "bad\xff utf8", 'account' => '', 'challenge_token' => 'x<y', 'remote_ip' => null]);
check('fields: empty ones dropped, malformed proof dropped, body still JSON',
      $sent[0]['body'] !== null && $sent[0]['body']['subject'] === "bad\u{FFFD} utf8"
      && !isset($sent[0]['body']['account']) && !isset($sent[0]['body']['challenge_token'])
      && !isset($sent[0]['body']['remote_ip']) && $sent[0]['body']['expected_action'] === 'signup');
$client = fake(200, $ok, [], $sent);
$client->verify($T, 'signin', ['account' => '42', 'login_result' => 'failure', 'challenge_token' => 'p.q']);
check('fields sent', $sent[0]['url'] === 'https://api.tylercaptcha.com/api/verify' && $sent[0]['body']['account'] === '42'
      && $sent[0]['body']['login_result'] === 'failure' && $sent[0]['body']['challenge_token'] === 'p.q');

// Outages: allowed, even in strict mode
foreach (['unreachable' => [0, ''], 'HTTP 500' => [500, 'oops'], 'HTTP 429' => [429, ''], 'HTML' => [200, '<html>'],
          'JSON without success' => [200, '{"detail":"x"}'], 'invalid secret' => [403, '{"detail":"invalid_secret"}']] as $name => [$status, $body]) {
    $v = fake($status, $body)->verify($T, 'contact');
    check("$name: let through", $v->isAllowed() && $v->isUnavailable());
}
$v = fake(0, new RuntimeException('boom'))->verify($T, 'contact');
check('transport exception: let through', $v->isAllowed() && $v->isUnavailable());

// Other calls
$client = fake(200, ['success' => true], [], $sent);
check('loginResult', $client->loginResult('R', false, '42') && $sent[0]['body'] == ['sk' => 'tk_pub_x', 'secret' => 'tk_sec_x', 'ref' => 'R', 'result' => 'failure', 'account' => '42']);
check('forgetAccount', fake(200, ['success' => true])->forgetAccount('42'));
check('checkKeys true', fake(200, ['success' => false, 'error' => 'invalid_or_expired_ref'])->checkKeys() === true);
check('checkKeys false', fake(403, '{}')->checkKeys() === false);
check('checkKeys unreachable', fake(0, '')->checkKeys() === null);
try {
    (new Client('tk_sec_x', ['transport' => new CallableTransport(function () {})]))->forgetAccount('1');
    check('site key required', false);
} catch (ConfigurationException $e) {
    check('site key required', true);
}
try { new Client(''); check('empty secret refused', false); } catch (ConfigurationException $e) { check('empty secret refused', true); }

// Helpers
check('account: internal id', Client::account('8412', 'x') === '8412');
check('account: hash of the typed login', Client::account(null, '  Dupont@Exemple.FR ') === 'h:' . hash('sha256', 'dupont@exemple.fr'));
check('Request: field, then header', Request::token(['tyler_token' => 'a.b'], []) === 'a.b'
      && Request::token([], ['HTTP_X_TYLER_TOKEN' => 'c.d']) === 'c.d' && Request::token(['tyler_token' => ['x']], []) === null
      && Request::challengeToken([], ['HTTP_X_TYLER_CHALLENGE' => 'e.f']) === 'e.f');
check('default transport', Client::defaultTransport() instanceof CurlTransport);

// Built-in transports against a running Tyler
if ($argc === 4) {
    [, $url, $sk, $secret] = $argv;
    foreach (['curl' => new CurlTransport(), 'stream' => new StreamTransport()] as $name => $transport) {
        $good = new Client($secret, ['site_key' => $sk, 'api_url' => $url, 'transport' => $transport]);
        $bad = new Client('tk_sec_nothere', ['site_key' => $sk, 'api_url' => $url, 'transport' => $transport]);
        check("$name: keys checked", $good->checkKeys() === true && $bad->checkKeys() === false);
        $v = $good->verify($T, 'contact');
        check("$name: forged token refused by Tyler", $v->isBlocked() && $v->error() === 'invalid_or_expired_token');
        $v = (new Client($secret, ['api_url' => 'http://127.0.0.1:9', 'transport' => $transport, 'logger' => function () {}]))->verify($T, 'x');
        check("$name: nothing listening, let through", $v->isAllowed() && $v->isUnavailable());
        $t0 = microtime(true);
        $v = (new Client($secret, ['api_url' => 'http://10.255.255.1', 'timeout' => 1.0, 'transport' => $transport, 'logger' => function () {}]))->verify($T, 'x');
        check("$name: timeout respected", $v->isUnavailable() && microtime(true) - $t0 < 1.8);
    }
}

echo $failed ? "\n$failed failed\n" : "\nall passed\n";
exit($failed ? 1 : 0);
