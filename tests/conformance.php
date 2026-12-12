<?php
// Replays ../conformance/cases.json, the behavior shared by every Tyler Captcha SDK: php tests/conformance.php
declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    if (strpos($class, 'TylerCaptcha\\') === 0) {
        require __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, 13)) . '.php';
    }
});

use TylerCaptcha\Client;
use TylerCaptcha\Transport\CallableTransport;

$doc = json_decode((string) file_get_contents(__DIR__ . '/../../conformance/cases.json'), true);
$failed = 0;
foreach ($doc['cases'] as $case) {
    $calls = [];
    $tyler = $case['tyler'] ?? null;
    $transport = new CallableTransport(function (string $url, string $json) use ($tyler, &$calls) {
        $calls[] = json_decode($json, true);
        if ($tyler === null || !empty($tyler['unreachable'])) {
            return null;
        }
        return [$tyler['status'], array_key_exists('raw', $tyler) ? $tyler['raw'] : json_encode($tyler['body'])];
    });
    $client = new Client('tk_sec_x', ['transport' => $transport, 'strict' => $case['strict'] ?? true,
                                     'logger' => function () {}] + ($case['client'] ?? []));
    $token = isset($case['token_b64']) ? base64_decode($case['token_b64']) : $case['token'];
    $v = $client->verify($token, $case['action'], $case['context'] ?? []);

    $e = $case['expect'];
    $problems = [];
    $got = [
        'decision' => $v->decision(), 'error' => $v->error(), 'unavailable' => $v->isUnavailable(),
        'quota_exceeded' => $v->isQuotaExceeded(), 'enforced' => $v->isEnforced(), 'ref' => $v->ref(),
        'calls_tyler' => $calls !== [], 'reference' => $v->reference(), 'refusal' => $client->refusal($v),
    ];
    $want = $e + ['unavailable' => false, 'quota_exceeded' => false, 'calls_tyler' => $tyler !== null];
    foreach (['refusal_text' => 'refusalText', 'refusal_html' => 'refusalHtml'] as $kind => $method) {
        foreach ($e[$kind] ?? [] as $lang => $text) {
            $got["$kind.$lang"] = $client->$method($v, $lang);
            $want["$kind.$lang"] = $text;
        }
    }
    foreach (array_keys($got) as $k) {
        if (array_key_exists($k, $want) && $got[$k] !== $want[$k]) {
            $problems[] = "$k: " . json_encode($got[$k]) . ', expected ' . json_encode($want[$k]);
        }
    }
    foreach ($e['sent'] ?? [] as $k => $value) {
        if (($calls[0][$k] ?? null) !== $value) {
            $problems[] = "sent $k: " . json_encode($calls[0][$k] ?? null) . ', expected ' . json_encode($value);
        }
    }
    foreach ($e['not_sent'] ?? [] as $k) {
        if (array_key_exists($k, $calls[0] ?? [])) {
            $problems[] = "$k sent";
        }
    }
    echo ($problems ? 'FAIL ' : 'ok   ') . $case['name'] . ($problems ? ': ' . implode('; ', $problems) : '') . "\n";
    $failed += $problems ? 1 : 0;
}
foreach ($doc['help_urls'] as $h) {
    $client = new Client('tk_sec_x', ['transport' => new CallableTransport(function () { return null; }),
                                     'site_key' => $h['site_key'] ?? '']);
    $got = $client->helpUrl($h['reference'], $h['lang']);
    if ($got !== $h['url']) {
        echo 'FAIL help_url(' . json_encode($h['reference']) . ', ' . json_encode($h['lang']) . "): $got, expected {$h['url']}\n";
        $failed++;
    }
}
echo $failed ? "\n$failed failed\n" : "\nall " . count($doc['cases']) . " cases and " . count($doc['help_urls']) . " help URLs passed\n";
exit($failed ? 1 : 0);
