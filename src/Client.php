<?php

declare(strict_types=1);

namespace TylerCaptcha;

use TylerCaptcha\Transport\CurlTransport;
use TylerCaptcha\Transport\StreamTransport;
use TylerCaptcha\Transport\Transport;
use TylerCaptcha\Transport\TransportException;

/**
 * Server-side client of Tyler Captcha.
 *
 *     $tyler = new Client(getenv('TYLER_SECRET'), ['site_key' => 'tk_pub_…']);
 *     $verdict = $tyler->verify(Request::token(), 'contact', ['subject' => $email]);
 *     if ($verdict->needsChallenge()) { http_response_code(409); exit('{"challenge":true}'); }
 *     if (!$verdict->isAllowed()) { http_response_code(403); exit; }
 *
 * The rules of docs/integration.md are applied here, so that every integration gets them right:
 *   - Tyler unreachable, or an answer that is not a verdict: allowed (a captcha outage must not take a site down);
 *   - no token, or a token Tyler refuses: refused, or allowed with 'strict' => false (observation phase);
 *   - quota of the plan used up: allowed, unchecked (Verdict::isQuotaExceeded());
 *   - nothing the visitor sends can turn into an error: a malformed token counts as missing.
 */
final class Client
{
    public const VERSION = '0.2.0';
    public const API_URL = 'https://api.tylercaptcha.com';
    private const TOKEN_RE = '/^[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+$/D';
    /** The help page of a refused visitor: in French, and in English for every other language. */
    public const HELP_URL = 'https://tylercaptcha.com/blocked/';
    public const HELP_URL_EN = 'https://tylercaptcha.com/en/blocked/';
    /** The refusal message in the languages of the widget: message, reference, contact (text, link), help. */
    public const MESSAGES = [
        'en' => ['Your submission could not be verified.', 'Reference: {ref}.', 'Contact the site: {url}.',
                 'Contact the site', 'What can I do?'],
        'fr' => ["Votre envoi n'a pas pu être vérifié.", 'Référence : {ref}.', 'Contacter le site : {url}.',
                 'Contacter le site', 'Que faire ?'],
        'de' => ['Ihre Übermittlung konnte nicht überprüft werden.', 'Referenz: {ref}.', 'Website kontaktieren: {url}.',
                 'Website kontaktieren', 'Was kann ich tun?'],
        'es' => ['No se ha podido verificar su envío.', 'Referencia: {ref}.', 'Contactar con el sitio: {url}.',
                 'Contactar con el sitio', '¿Qué puedo hacer?'],
    ];

    /** @var string */
    private $secret;
    /** @var string|null */
    private $siteKey;
    /** @var string */
    private $apiUrl;
    /** @var float */
    private $timeout;
    /** @var bool */
    private $strict;
    /** @var Transport */
    private $transport;
    /** @var callable(string, string): void */
    private $logger;
    /** @var string|null */
    private $contactUrl;
    /** @var string */
    private $lang;

    /**
     * @param string $secret The site's secret (tk_sec_… or tk_sec_test_…). Server-side only.
     * @param array{
     *     site_key?: string,
     *     api_url?: string,
     *     timeout?: float,
     *     strict?: bool,
     *     transport?: Transport,
     *     logger?: callable(string, string): void,
     *     contact_url?: string,
     *     lang?: string
     * } $options
     *   site_key  the public key (tk_pub_… or tk_test_…): needed by loginResult(), forgetAccount() and checkKeys()
     *   api_url   another address of the API (tests)
     *   timeout   seconds for each call to Tyler, 3 by default: past it, the request is allowed
     *   strict    true (default): a missing or refused token is refused. false: allowed, for the observation phase
     *   transport how to reach Tyler; by default curl if present, otherwise PHP streams
     *   logger    receives (level, message), level "warning" or "error"; error_log() by default
     *   contact_url your contact page (https://… or a path such as /contact), in the refusal message
     *   lang      language of the refusal message by default: en (default), fr, de or es
     * The site key also goes in helpUrl(), for the help page to show your contact page (set in the console).
     * @throws ConfigurationException when no way to make an HTTPS request exists, or contact_url is not an address
     */
    public function __construct(string $secret, array $options = [])
    {
        if ($secret === '') {
            throw new ConfigurationException('Tyler Captcha: the secret is empty');
        }
        $this->secret = $secret;
        $this->siteKey = isset($options['site_key']) && $options['site_key'] !== '' ? (string) $options['site_key'] : null;
        $this->apiUrl = rtrim((string) ($options['api_url'] ?? self::API_URL), '/');
        $this->timeout = (float) ($options['timeout'] ?? 3.0);
        $this->strict = (bool) ($options['strict'] ?? true);
        $this->transport = $options['transport'] ?? self::defaultTransport();
        $this->logger = $options['logger'] ?? static function (string $level, string $message): void {
            error_log('[' . $level . '] ' . $message);
        };
        $contact = isset($options['contact_url']) ? (string) $options['contact_url'] : '';
        if ($contact !== '' && !preg_match('#^(https?://|/(?!/))#', $contact)) {
            throw new ConfigurationException('Tyler Captcha: contact_url must start with https://, http:// or /');
        }
        $this->contactUrl = $contact !== '' ? $contact : null;
        $this->lang = self::lang($options['lang'] ?? 'en');
    }

    /**
     * Tyler Captcha's help page for a refused visitor: what to try, then how to contact you. The reference and the
     * site key go in the fragment (#…), never sent to a server.
     */
    public function helpUrl(?string $reference = null, ?string $lang = null): string
    {
        $url = self::lang($lang ?? $this->lang) === 'fr' ? self::HELP_URL : self::HELP_URL_EN;
        $parts = [];
        if ($reference !== null && preg_match('/^[0-9a-f]{8}$/D', $reference)) {
            $parts[] = 'ref=' . $reference;
        }
        if ($this->siteKey !== null && preg_match('/^[A-Za-z0-9_]{4,64}$/D', $this->siteKey)) {
            $parts[] = 'k=' . $this->siteKey;
        }
        return $url . ($parts ? '#' . implode('&', $parts) : '');
    }

    /**
     * The JSON body of a refusal: ['error' => 'refused', 'reference', 'contact', 'help']. Nothing about the cause:
     * the same for every refusal.
     *
     * @return array<string, string>
     */
    public function refusal(Verdict $verdict, ?string $lang = null): array
    {
        $out = ['error' => 'refused'];
        if ($verdict->reference() !== null) {
            $out['reference'] = $verdict->reference();
        }
        if ($this->contactUrl !== null) {
            $out['contact'] = $this->contactUrl;
        }
        $out['help'] = $this->helpUrl($verdict->reference(), $lang);
        return $out;
    }

    /** The refusal message in plain text: neutral, with the reference, your contact page and the help page. */
    public function refusalText(Verdict $verdict, ?string $lang = null): string
    {
        [$msg, $ref, $contact, , $help] = self::MESSAGES[self::lang($lang ?? $this->lang)];
        $out = [$msg];
        if ($verdict->reference() !== null) {
            $out[] = str_replace('{ref}', $verdict->reference(), $ref);
        }
        if ($this->contactUrl !== null) {
            $out[] = str_replace('{url}', $this->contactUrl, $contact);
        }
        $out[] = $help . ' ' . $this->helpUrl($verdict->reference(), $lang);
        return implode(' ', $out);
    }

    /** The refusal message as an HTML paragraph (class tyler-refusal), escaped, ready to show in a form. */
    public function refusalHtml(Verdict $verdict, ?string $lang = null): string
    {
        [$msg, $ref, , $contact, $help] = self::MESSAGES[self::lang($lang ?? $this->lang)];
        $out = [self::esc($msg)];
        if ($verdict->reference() !== null) {
            $out[] = str_replace('{ref}', '<code>' . $verdict->reference() . '</code>', self::esc($ref));
        }
        if ($this->contactUrl !== null) {
            $out[] = '<a href="' . self::esc($this->contactUrl) . '">' . self::esc($contact) . '</a>.';
        }
        $out[] = '<a href="' . self::esc($this->helpUrl($verdict->reference(), $lang))
            . '" target="_blank" rel="noopener noreferrer">' . self::esc($help) . '</a>';
        return '<p class="tyler-refusal">' . implode(' ', $out) . '</p>';
    }

    private static function lang(?string $lang): string
    {
        $code = strtolower(substr(trim((string) $lang), 0, 2));
        return isset(self::MESSAGES[$code]) ? $code : 'en';
    }

    /** HTML escaping shared by every SDK: & < > " (attributes are double-quoted). */
    private static function esc(string $text): string
    {
        return str_replace(['&', '<', '>', '"'], ['&amp;', '&lt;', '&gt;', '&quot;'], $text);
    }

    /**
     * Built-in transport: curl when the extension is loaded, otherwise PHP streams.
     *
     * A PSR-18 client of the application is never picked on its own: its timeout is out of reach, and a call that
     * hangs would hold the visitor's request. Pass one explicitly (Psr18Transport) with a short timeout.
     *
     * @throws ConfigurationException
     */
    public static function defaultTransport(): Transport
    {
        if (CurlTransport::isAvailable()) {
            return new CurlTransport();
        }
        if (StreamTransport::isAvailable()) {
            return new StreamTransport();
        }
        throw new ConfigurationException(
            'Tyler Captcha: no way to make an HTTPS request (no curl extension, and no https stream: '
            . 'allow_url_fopen off or openssl missing). Pass a transport in the options.'
        );
    }

    /**
     * Asks Tyler whether the visitor who sent this form looks human.
     *
     * @param string|null $token          tyler_token field or X-Tyler-Token header (Request::token())
     * @param string      $expectedAction the form's action, as in data-tyler-action: its settings decide
     * @param array{
     *     subject?: string|null,
     *     account?: string|null,
     *     remote_ip?: string|null,
     *     challenge_token?: string|null,
     *     login_result?: string|null
     * } $context
     *   subject          resource targeted (e-mail, domain, identifier): hammering and enumeration
     *   account          the account concerned: Client::account()
     *   remote_ip        the visitor's IP, only if reliable on your side
     *   challenge_token  proof of a passed challenge (Request::challengeToken())
     *   login_result     "success" or "failure", for a login whose password was checked before this call
     */
    public function verify(?string $token, string $expectedAction, array $context = []): Verdict
    {
        $token = self::cleanToken($token, 4096);
        if ($token === null) {
            return $this->refused('missing_token', $expectedAction);
        }
        $body = ['secret' => $this->secret, 'token' => $token, 'expected_action' => $expectedAction];
        foreach (['subject', 'account', 'remote_ip', 'login_result'] as $field) {
            if (isset($context[$field]) && (string) $context[$field] !== '') {
                $body[$field] = (string) $context[$field];
            }
        }
        $proof = self::cleanToken($context['challenge_token'] ?? null, 1024);
        if ($proof !== null) {
            $body['challenge_token'] = $proof;
        }

        $answer = $this->call('/api/verify', $body, $status);
        if ($status === 403) {   // only for a secret no site has: a mistake of the site, not the visitor's doing
            $this->log('error', 'Tyler Captcha: secret refused (HTTP 403), "' . $expectedAction . '" let through: check TYLER_SECRET');
            return Verdict::unavailable('invalid_secret');
        }
        if ($answer === null || !isset($answer['success'])) {
            $this->log('error', 'Tyler Captcha: no answer (HTTP ' . $status . '), "' . $expectedAction . '" let through');
            return Verdict::unavailable($status === 0 ? 'unreachable' : 'http_' . $status);
        }
        if ($answer['success'] !== true) {
            $error = is_string($answer['error'] ?? null) ? $answer['error'] : 'invalid_token';
            if ($error === 'wrong_secret_kind') {   // a bot with the test key's token, or keys of the two pairs mixed up
                $this->log('warning', 'Tyler Captcha: token of the other key kind for "' . $expectedAction . '": '
                    . 'the test key goes with a tk_sec_test_ secret, the public key with a tk_sec_ one');
            }
            return $this->refused($error, $expectedAction);
        }
        $verdict = Verdict::fromAnswer($answer);
        if ($verdict->isQuotaExceeded()) {
            $this->log('error', 'Tyler Captcha: monthly quota reached, forms are let through unchecked until the end of the month');
        }
        return $verdict;
    }

    /**
     * Outcome of a login whose password was checked after verify(): give the verdict's ref() and the same account.
     * Information for the next verifications only: never wait on it to answer the visitor.
     */
    public function loginResult(string $ref, bool $success, ?string $account = null): bool
    {
        $body = ['sk' => $this->requireSiteKey(), 'secret' => $this->secret, 'ref' => $ref,
                 'result' => $success ? 'success' : 'failure'];
        if ($account !== null && $account !== '') {
            $body['account'] = $account;
        }
        return ($this->call('/api/login/result', $body)['success'] ?? false) === true;
    }

    /** Right to erasure: Tyler forgets an account (the same value as sent in verify()). */
    public function forgetAccount(string $account): bool
    {
        $body = ['sk' => $this->requireSiteKey(), 'secret' => $this->secret, 'account' => $account];
        return ($this->call('/api/account/forget', $body)['success'] ?? false) === true;
    }

    /**
     * Are the site key and the secret a valid pair? true or false once Tyler answered, null if unreachable.
     * Nothing is recorded: for a settings page, or a check at deployment.
     */
    public function checkKeys(): ?bool
    {
        $body = ['sk' => $this->requireSiteKey(), 'secret' => $this->secret, 'ref' => 'check', 'result' => 'success'];
        $this->call('/api/login/result', $body, $status);
        return $status === 200 ? true : ($status === 403 ? false : null);
    }

    /**
     * The value to send as "account": the internal id of an existing account, otherwise "h:" and the SHA-256 of
     * the identifier typed (lower case, trimmed), so that the identifier itself never leaves your server.
     */
    public static function account(?string $internalId, string $typedLogin = ''): string
    {
        if ($internalId !== null && $internalId !== '') {
            return $internalId;
        }
        $login = trim($typedLogin);
        $lower = function_exists('mb_strtolower') ? mb_strtolower($login, 'UTF-8') : strtolower($login);
        return 'h:' . hash('sha256', $lower);
    }

    private function refused(string $error, string $action): Verdict
    {
        if (!$this->strict) {
            $this->log('warning', 'Tyler Captcha: "' . $action . '" without a valid token (' . $error . '), let through (strict off)');
        }
        return Verdict::invalidToken($error, $this->strict);
    }

    /** A token the visitor could have shaped: anything but the expected form counts as missing. */
    private static function cleanToken($value, int $max): ?string
    {
        if (!is_string($value) || $value === '' || strlen($value) > $max || !preg_match(self::TOKEN_RE, $value)) {
            return null;
        }
        return $value;
    }

    /**
     * @param array<string, string> $body
     * @return array<string, mixed>|null the decoded answer, null if there is none
     */
    private function call(string $path, array $body, ?int &$status = null): ?array
    {
        $status = 0;
        // A visitor's field that is not UTF-8 must not make the body empty
        $json = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        try {
            $response = $this->transport->post($this->apiUrl . $path, (string) $json, $this->timeout);
        } catch (TransportException $e) {
            $this->log('warning', 'Tyler Captcha: ' . $e->getMessage());
            return null;
        }
        $status = $response->status;
        $answer = json_decode($response->body, true);
        return $status === 200 && is_array($answer) ? $answer : null;
    }

    private function requireSiteKey(): string
    {
        if ($this->siteKey === null) {
            throw new ConfigurationException('Tyler Captcha: this call needs the site key (option "site_key")');
        }
        return $this->siteKey;
    }

    private function log(string $level, string $message): void
    {
        ($this->logger)($level, $message);
    }
}
