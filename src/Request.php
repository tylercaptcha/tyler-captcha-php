<?php

declare(strict_types=1);

namespace TylerCaptcha;

/** Where the page puts the tokens: a form field (data-tyler forms) or a header (window.tyler.fetch, getToken). */
final class Request
{
    /**
     * @param array<string, mixed>|null $post   $_POST by default
     * @param array<string, mixed>|null $server $_SERVER by default
     */
    public static function token(?array $post = null, ?array $server = null): ?string
    {
        return self::read('tyler_token', 'HTTP_X_TYLER_TOKEN', $post, $server);
    }

    /** Proof of a passed challenge: challenge_token field, or X-Tyler-Challenge header. */
    public static function challengeToken(?array $post = null, ?array $server = null): ?string
    {
        return self::read('challenge_token', 'HTTP_X_TYLER_CHALLENGE', $post, $server);
    }

    private static function read(string $field, string $header, ?array $post, ?array $server): ?string
    {
        $post = $post ?? $_POST;
        $server = $server ?? $_SERVER;
        foreach ([$post[$field] ?? null, $server[$header] ?? null] as $value) {
            if (is_string($value) && $value !== '') {
                return $value;
            }
        }
        return null;
    }
}
