<?php

declare(strict_types=1);

namespace TylerCaptcha\Transport;

use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Your application's PSR-18 client (Guzzle, Symfony HttpClient…), to keep its proxy and logs. PSR-18 has no
 * timeout: set a short one on the client itself (3 s), or a hung Tyler would hold your visitor's request.
 */
final class Psr18Transport implements Transport
{
    /** @var ClientInterface */
    private $client;
    /** @var RequestFactoryInterface */
    private $requests;
    /** @var StreamFactoryInterface */
    private $streams;

    public function __construct(ClientInterface $client, RequestFactoryInterface $requests, StreamFactoryInterface $streams)
    {
        $this->client = $client;
        $this->requests = $requests;
        $this->streams = $streams;
    }

    public function post(string $url, string $json, float $timeout): Response
    {
        $request = $this->requests->createRequest('POST', $url)
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('Accept', 'application/json')
            ->withBody($this->streams->createStream($json));
        try {
            $response = $this->client->sendRequest($request);
        } catch (ClientExceptionInterface $e) {
            throw new TransportException('Tyler unreachable (' . $e->getMessage() . ')', 0, $e);
        }
        return new Response($response->getStatusCode(), (string) $response->getBody());
    }
}
