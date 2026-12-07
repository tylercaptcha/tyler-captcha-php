<?php

declare(strict_types=1);

namespace TylerCaptcha\Transport;

/**
 * A transport from a function, to use the HTTP layer of a framework. The function returns [status, body], and
 * throws or returns null when no HTTP answer was received. WordPress:
 *
 *     new CallableTransport(function (string $url, string $json, float $timeout) {
 *         $r = wp_remote_post($url, ['body' => $json, 'timeout' => $timeout,
 *                                    'headers' => ['Content-Type' => 'application/json']]);
 *         return is_wp_error($r) ? null : [(int) wp_remote_retrieve_response_code($r), wp_remote_retrieve_body($r)];
 *     });
 */
final class CallableTransport implements Transport
{
    /** @var callable(string, string, float): (array{0: int, 1: string}|null) */
    private $send;

    /** @param callable(string, string, float): (array{0: int, 1: string}|null) $send */
    public function __construct(callable $send)
    {
        $this->send = $send;
    }

    public function post(string $url, string $json, float $timeout): Response
    {
        try {
            $result = ($this->send)($url, $json, $timeout);
        } catch (\Throwable $e) {
            throw new TransportException('Tyler unreachable (' . $e->getMessage() . ')', 0, $e);
        }
        if (!is_array($result) || !isset($result[0], $result[1]) || (int) $result[0] === 0) {
            throw new TransportException('Tyler unreachable (no answer)');
        }
        return new Response((int) $result[0], (string) $result[1]);
    }
}
