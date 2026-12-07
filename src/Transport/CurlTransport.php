<?php

declare(strict_types=1);

namespace TylerCaptcha\Transport;

use TylerCaptcha\Client;

final class CurlTransport implements Transport
{
    public static function isAvailable(): bool
    {
        return function_exists('curl_init');
    }

    public function post(string $url, string $json, float $timeout): Response
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new TransportException('curl_init failed');
        }
        $ms = max(1, (int) round($timeout * 1000));
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $json,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
            CURLOPT_USERAGENT => 'tyler-captcha-php/' . Client::VERSION,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT_MS => $ms,
            CURLOPT_CONNECTTIMEOUT_MS => min($ms, 2000),
            CURLOPT_NOSIGNAL => true,          // sub-second timeouts without signals
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);
        if (!is_string($body) || $status === 0) {
            throw new TransportException('Tyler unreachable (curl: ' . ($error !== '' ? $error : 'no answer') . ')');
        }
        return new Response($status, $body);
    }
}
