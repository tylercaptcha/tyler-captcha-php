<?php

declare(strict_types=1);

namespace TylerCaptcha\Transport;

use TylerCaptcha\Client;

/** PHP's own HTTP client (file_get_contents with a context): no extension but openssl. */
final class StreamTransport implements Transport
{
    public static function isAvailable(): bool
    {
        return filter_var(ini_get('allow_url_fopen'), FILTER_VALIDATE_BOOLEAN)
            && in_array('https', stream_get_wrappers(), true);
    }

    public function post(string $url, string $json, float $timeout): Response
    {
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\nAccept: application/json\r\n"
                    . 'User-Agent: tyler-captcha-php/' . Client::VERSION . "\r\nConnection: close\r\n",
                'content' => $json,
                'timeout' => $timeout,
                'ignore_errors' => true,     // the body of a 4xx/5xx too
                'follow_location' => 0,
            ],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $http_response_header = null;
        $body = @file_get_contents($url, false, $context);
        $headers = function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : $http_response_header;
        $status = 0;
        if (is_array($headers) && isset($headers[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $headers[0], $m)) {
            $status = (int) $m[1];
        }
        if (!is_string($body) || $status === 0) {
            $error = error_get_last();
            throw new TransportException('Tyler unreachable (stream: ' . ($error['message'] ?? 'no answer') . ')');
        }
        return new Response($status, $body);
    }
}
