<?php

declare(strict_types=1);


header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Proxy-Meta, X-Bridge-Key');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$apiKey = getenv('BRIDGE_API_KEY') ?: '';
if ($apiKey !== '' && !checkApiKey($apiKey)) {
    jsonError(401, 'Invalid or missing API key (Authorization: Bearer … or X-Bridge-Key).');
    exit;
}

try {
    $meta = extractMeta();
    validateMeta($meta);

    $response = forwardRequest($meta);

    sendResponse($response);
} catch (InvalidArgumentException $e) {
    jsonError(400, $e->getMessage());
} catch (RuntimeException $e) {
    jsonError(502, $e->getMessage());
}

function checkApiKey(string $expected): bool
{
    $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (preg_match('/^Bearer\s+(.+)$/i', $auth, $m)) {
        return hash_equals($expected, trim($m[1]));
    }

    $key = $_SERVER['HTTP_X_BRIDGE_KEY'] ?? '';
    return $key !== '' && hash_equals($expected, $key);
}

function extractMeta(): array
{
    $rawBody = file_get_contents('php://input') ?: '';
    $contentType = $_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? '';

    if (str_contains(strtolower($contentType), 'application/json') && $rawBody !== '') {
        $payload = json_decode($rawBody, true);
        if (json_last_error() === JSON_ERROR_NONE && is_array($payload)) {
            if (isset($payload['meta']) && is_array($payload['meta'])) {
                $meta = normalizeMeta($payload['meta']);
                if (!array_key_exists('body', $meta) && array_key_exists('body', $payload)) {
                    $meta['body'] = $payload['body'];
                }
                return $meta;
            }

            if (looksLikeMeta($payload)) {
                return normalizeMeta($payload);
            }
        }
    }

    $headerMeta = $_SERVER['HTTP_X_PROXY_META'] ?? $_SERVER['HTTP_X_BRIDGE_META'] ?? null;
    if ($headerMeta !== null && $headerMeta !== '') {
        $payload = decodeMetaString($headerMeta);
        if (!is_array($payload)) {
            throw new InvalidArgumentException('Invalid proxy meta header (JSON or base64 JSON expected).');
        }

        $meta = normalizeMeta($payload);
        if (!array_key_exists('body', $meta) && $rawBody !== '') {
            $meta['body'] = $rawBody;
        }

        return $meta;
    }

    $queryMeta = $_GET['meta'] ?? null;
    if (is_string($queryMeta) && $queryMeta !== '') {
        $payload = decodeMetaString($queryMeta);
        if (!is_array($payload)) {
            throw new InvalidArgumentException('Invalid ?meta= value (JSON or base64 JSON expected).');
        }

        return normalizeMeta($payload);
    }

    $url = $_GET['url'] ?? $_GET['target'] ?? null;
    if ($url !== null && $url !== '') {
        return buildMetaFromCurrentRequest($url, $rawBody);
    }

    throw new InvalidArgumentException(
        'Missing request meta. Send JSON {"meta": {...}}, flat JSON with "url", X-Proxy-Meta header, ?meta=..., or ?url=...'
    );
}


function decodeMetaString(string $value): ?array
{
    $trimmed = trim($value);
    $json = base64_decode($trimmed, true);
    if ($json !== false) {
        $decoded = json_decode($json, true);
        if (is_array($decoded)) {
            return $decoded;
        }
    }

    $decoded = json_decode($trimmed, true);
    return is_array($decoded) ? $decoded : null;
}


function looksLikeMeta(array $data): bool
{
    return isset($data['url']) || isset($data['destination']) || isset($data['target']);
}

function buildMetaFromCurrentRequest(string $targetUrl, string $rawBody): array
{
    $query = $_GET;
    unset($query['url'], $query['target'], $query['meta'], $query['format']);

    return normalizeMeta([
        'url' => $targetUrl,
        'method' => $_SERVER['REQUEST_METHOD'] ?? 'GET',
        'headers' => collectIncomingHeaders(),
        'query' => $query,
        'body' => $rawBody !== '' ? $rawBody : null,
        'client' => clientInfo(),
    ]);
}

function collectIncomingHeaders(): array
{
    $headers = [];
    $skip = [
        'host',
        'content-length',
        'connection',
        'x-proxy-meta',
        'x-bridge-meta',
        'x-bridge-key',
        'authorization',
    ];

    foreach ($_SERVER as $key => $value) {
        if (!str_starts_with($key, 'HTTP_')) {
            continue;
        }

        $name = str_replace('_', '-', strtolower(substr($key, 5)));
        if (in_array($name, $skip, true)) {
            continue;
        }

        $headers[headerName($name)] = $value;
    }

    if (isset($_SERVER['CONTENT_TYPE'])) {
        $headers['Content-Type'] = $_SERVER['CONTENT_TYPE'];
    }

    return $headers;
}

function headerName(string $lowerName): string
{
    return implode('-', array_map(
        static fn(string $part) => ucfirst($part),
        explode('-', $lowerName)
    ));
}

function normalizeMeta(array $meta): array
{
    if (isset($meta['target']) && is_array($meta['target'])) {
        $meta = array_merge($meta['target'], array_diff_key($meta, ['target' => true]));
    }

    $normalized = [
        'url' => $meta['url'] ?? $meta['destination'] ?? $meta['target'] ?? null,
        'method' => strtoupper((string) ($meta['method'] ?? 'GET')),
        'headers' => is_array($meta['headers'] ?? null) ? $meta['headers'] : [],
        'query' => is_array($meta['query'] ?? null) ? $meta['query'] : [],
        'body' => $meta['body'] ?? $meta['payload'] ?? null,
        'body_encoding' => strtolower((string) ($meta['body_encoding'] ?? 'raw')),
        'timeout' => (int) ($meta['timeout'] ?? 30),
        'follow_redirects' => (bool) ($meta['follow_redirects'] ?? true),
        'verify_ssl' => (bool) ($meta['verify_ssl'] ?? true),
        'client' => is_array($meta['client'] ?? null) ? $meta['client'] : clientInfo(),
        'received_at' => $meta['received_at'] ?? gmdate('c'),
    ];

    if (isset($meta['cookies']) && is_array($meta['cookies'])) {
        $normalized['cookies'] = $meta['cookies'];
    }

    return $normalized;
}

function clientInfo(): array
{
    return [
        'ip' => $_SERVER['HTTP_X_FORWARDED_FOR']
            ?? $_SERVER['HTTP_CLIENT_IP']
            ?? $_SERVER['REMOTE_ADDR']
            ?? null,
        'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? null,
        'request_uri' => $_SERVER['REQUEST_URI'] ?? null,
        'request_method' => $_SERVER['REQUEST_METHOD'] ?? null,
    ];
}

function validateMeta(array $meta): void
{
    if (empty($meta['url']) || !is_string($meta['url'])) {
        throw new InvalidArgumentException('meta.url is required.');
    }

    if (!filter_var($meta['url'], FILTER_VALIDATE_URL)) {
        throw new InvalidArgumentException('meta.url must be a valid absolute URL.');
    }

    $scheme = parse_url($meta['url'], PHP_URL_SCHEME);
    if (!in_array(strtolower((string) $scheme), ['http', 'https'], true)) {
        throw new InvalidArgumentException('Only http and https destinations are allowed.');
    }

    $allowedMethods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
    if (!in_array($meta['method'], $allowedMethods, true)) {
        throw new InvalidArgumentException('Unsupported HTTP method.');
    }

    if ($meta['timeout'] < 1 || $meta['timeout'] > 300) {
        throw new InvalidArgumentException('meta.timeout must be between 1 and 300 seconds.');
    }
}

function buildDestinationUrl(array $meta): string
{
    $url = $meta['url'];
    $query = $meta['query'];

    unset($query['url'], $query['target'], $query['meta'], $query['format']);

    if ($query === []) {
        return $url;
    }

    $separator = str_contains($url, '?') ? '&' : '?';
    return $url . $separator . http_build_query($query);
}

function prepareBody(array $meta): ?string
{
    $body = $meta['body'];

    if ($body === null || $body === '') {
        return null;
    }

    if (is_array($body) || is_object($body)) {
        return json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    $body = (string) $body;
    if (($meta['body_encoding'] ?? 'raw') === 'base64') {
        $decoded = base64_decode($body, true);
        if ($decoded === false) {
            throw new InvalidArgumentException('Invalid base64 body in meta.');
        }
        return $decoded;
    }

    return $body;
}

function forwardRequest(array $meta): array
{
    if (!function_exists('curl_init')) {
        throw new RuntimeException('PHP cURL extension is required.');
    }

    $url = buildDestinationUrl($meta);
    $method = $meta['method'];
    $body = prepareBody($meta);

    $ch = curl_init($url);
    if ($ch === false) {
        throw new RuntimeException('Failed to initialize cURL.');
    }

    $started = microtime(true);
    $responseHeaders = [];

    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => true,
        CURLOPT_FOLLOWLOCATION => $meta['follow_redirects'],
        CURLOPT_MAXREDIRS => 10,
        CURLOPT_TIMEOUT => $meta['timeout'],
        CURLOPT_CONNECTTIMEOUT => min(30, $meta['timeout']),
        CURLOPT_SSL_VERIFYPEER => $meta['verify_ssl'],
        CURLOPT_SSL_VERIFYHOST => $meta['verify_ssl'] ? 2 : 0,
        CURLOPT_ENCODING => '',
        CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$responseHeaders): int {
            $length = strlen($headerLine);
            $headerLine = trim($headerLine);

            if ($headerLine === '' || !str_contains($headerLine, ':')) {
                return $length;
            }

            [$name, $value] = explode(':', $headerLine, 2);
            $name = trim($name);
            $value = trim($value);

            if (!isset($responseHeaders[$name])) {
                $responseHeaders[$name] = [];
            }

            $responseHeaders[$name][] = $value;
            return $length;
        },
    ]);

    $outboundHeaders = [];
    foreach ($meta['headers'] as $name => $value) {
        if (is_int($name)) {
            if (is_string($value)) {
                $outboundHeaders[] = $value;
            }
            continue;
        }

        $outboundHeaders[] = $name . ': ' . $value;
    }

    if (isset($meta['cookies']) && is_array($meta['cookies']) && $meta['cookies'] !== []) {
        $cookiePairs = [];
        foreach ($meta['cookies'] as $name => $value) {
            $cookiePairs[] = rawurlencode((string) $name) . '=' . rawurlencode((string) $value);
        }
        $outboundHeaders[] = 'Cookie: ' . implode('; ', $cookiePairs);
    }

    if ($outboundHeaders !== []) {
        curl_setopt($ch, CURLOPT_HTTPHEADER, $outboundHeaders);
    }

    if ($body !== null && !in_array($method, ['GET', 'HEAD'], true)) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }

    $rawResponse = curl_exec($ch);
    $curlError = curl_error($ch);
    $statusCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);

    if ($rawResponse === false) {
        throw new RuntimeException('Upstream request failed: ' . $curlError);
    }

    $durationMs = (int) round((microtime(true) - $started) * 1000);
    $responseBody = substr($rawResponse, $headerSize);

    return [
        'status' => $statusCode > 0 ? $statusCode : 502,
        'headers' => $responseHeaders,
        'body' => $responseBody,
        'duration_ms' => $durationMs,
        'meta' => [
            'forwarded_to' => $url,
            'method' => $method,
            'request_meta' => $meta,
        ],
    ];
}

function sendResponse(array $response): void
{
    $format = strtolower((string) ($_GET['format'] ?? 'mirror'));

    if ($format === 'json') {
        http_response_code(200);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode([
            'ok' => $response['status'] >= 200 && $response['status'] < 300,
            'status' => $response['status'],
            'headers' => $response['headers'],
            'body' => $response['body'],
            'body_base64' => base64_encode($response['body']),
            'duration_ms' => $response['duration_ms'],
            'meta' => $response['meta'],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        return;
    }

    http_response_code($response['status']);

    $skipHeaders = [
        'transfer-encoding',
        'content-encoding',
        'connection',
        'keep-alive',
        'proxy-authenticate',
        'proxy-authorization',
        'te',
        'trailers',
        'upgrade',
    ];

    foreach ($response['headers'] as $name => $values) {
        $lower = strtolower($name);
        if (in_array($lower, $skipHeaders, true)) {
            continue;
        }

        foreach ($values as $value) {
            header($name . ': ' . $value, false);
        }
    }

    header('X-Proxy-Status: forwarded');
    header('X-Proxy-Target: ' . $response['meta']['forwarded_to']);
    header('X-Proxy-Duration-Ms: ' . $response['duration_ms']);

    echo $response['body'];
}

function jsonError(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');

    echo json_encode([
        'error' => true,
        'message' => $message,
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
}
