<?php

declare(strict_types=1);

namespace TylerCaptcha\Transport;

/** How the client reaches Tyler: one JSON POST, within a timeout. */
interface Transport
{
    /**
     * @param float $timeout seconds for the whole call
     * @throws TransportException when no HTTP answer was received (network, TLS, timeout)
     */
    public function post(string $url, string $json, float $timeout): Response;
}
