<?php

declare(strict_types=1);

namespace SentinelAudit\Collectors;

use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;

/**
 * Bounded, same-origin HTTP crawler and probe collector for live site DAST scanning.
 * Inspects rendered HTML pages, linked compiled JS bundles, response headers, cookies,
 * and optionally sensitive public endpoints (.env, .git/HEAD, phpinfo.php, etc.).
 */
final class LiveHttpCollector
{
    /**
     * @return array{targets: list<ScanTarget>, errors: list<string>}
     */
    public function collect(string $seedUrl, Config $config): array
    {
        $parsedSeed = parse_url($seedUrl);
        if ($parsedSeed === false || !isset($parsedSeed['scheme'], $parsedSeed['host'])) {
            return [
                'targets' => [],
                'errors' => [sprintf('Invalid URL provided for live scan: %s', $seedUrl)],
            ];
        }

        $scheme = strtolower($parsedSeed['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            return [
                'targets' => [],
                'errors' => [sprintf('Unsupported URL scheme "%s". Only http and https are supported.', $scheme)],
            ];
        }

        $origin = $this->originOf($parsedSeed);
        $liveCfg = $config->live;
        $maxPages = max(1, (int) ($liveCfg['max_pages'] ?? 15));
        $maxDepth = max(0, (int) ($liveCfg['max_depth'] ?? 2));
        $rateLimitMs = max(0, (int) ($liveCfg['rate_limit_ms'] ?? 100));
        $scanLinkedScripts = (bool) ($liveCfg['scan_linked_scripts'] ?? true);
        $maxLinkedScripts = max(0, (int) ($liveCfg['max_linked_scripts'] ?? 10));

        $targets = [];
        $errors = [];
        $visited = [];
        $visitedScripts = [];

        /** @var list<array{url: string, depth: int}> $queue */
        $queue = [['url' => $seedUrl, 'depth' => 0]];

        while ($queue !== [] && count($visited) < $maxPages) {
            $item = array_shift($queue);
            $url = $this->normalizeUrl($item['url']);
            $depth = $item['depth'];

            if (isset($visited[$url])) {
                continue;
            }
            $visited[$url] = true;

            if (count($visited) > 1 && $rateLimitMs > 0) {
                usleep($rateLimitMs * 1000);
            }

            $response = $this->fetch($url, $liveCfg);
            if ($response['error'] !== null) {
                $errors[] = sprintf('HTTP request failed for %s: %s', $url, $response['error']);
                continue;
            }

            $contentType = strtolower($response['headers']['content-type'] ?? 'text/html');
            $language = str_contains($contentType, 'javascript')
                ? 'javascript'
                : (str_contains($contentType, 'json') ? 'json' : 'html');

            $targets[] = new ScanTarget(
                identifier: $url,
                relativePath: $url,
                type: TargetType::LivePage,
                language: $language,
                content: $response['body'],
                metadata: [
                    'url' => $url,
                    'status' => $response['status'],
                    'headers' => $response['headers'],
                    'set_cookies' => $response['set_cookies'],
                    'content_type' => $contentType,
                    'probe_kind' => 'page',
                ],
            );

            if (!str_contains($contentType, 'html')) {
                continue;
            }

            // Non-destructive reflected XSS canary probe on crawled GET URLs with query parameters
            if ((bool) ($liveCfg['check_reflected_xss'] ?? true) && str_contains($contentType, 'html')) {
                $parsedCur = parse_url($url);
                if (is_array($parsedCur) && isset($parsedCur['query']) && $parsedCur['query'] !== '') {
                    parse_str($parsedCur['query'], $qParams);
                    $marker = 'sntlxss731';
                    $canary = $marker . '"\'<>';
                    $baseNoQuery = $this->originOf($parsedCur) . ($parsedCur['path'] ?? '/');
                    foreach (array_keys($qParams) as $paramKey) {
                        $probeParams = $qParams;
                        $probeParams[$paramKey] = $canary;
                        $probeUrl = $baseNoQuery . '?' . http_build_query($probeParams);
                        $xssRes = $this->fetch($probeUrl, $liveCfg);
                        if ($xssRes['error'] === null && str_contains(strtolower($xssRes['headers']['content-type'] ?? 'text/html'), 'html')) {
                            $targets[] = new ScanTarget(
                                identifier: $probeUrl,
                                relativePath: $url,
                                type: TargetType::LivePage,
                                language: 'html',
                                content: $xssRes['body'],
                                metadata: [
                                    'url' => $url,
                                    'status' => $xssRes['status'],
                                    'headers' => $xssRes['headers'],
                                    'set_cookies' => $xssRes['set_cookies'],
                                    'content_type' => $xssRes['headers']['content-type'] ?? 'text/html',
                                    'probe_kind' => 'xss_probe',
                                    'probe_param' => (string) $paramKey,
                                    'canary' => $canary,
                                    'canary_marker' => $marker,
                                ],
                            );
                        }
                    }
                }
            }

            // Discover same-origin links for crawling
            if ($depth < $maxDepth) {
                foreach ($this->extractLinks($response['body'], $url) as $nextUrl) {
                    $parsedNext = parse_url($nextUrl);
                    if ($parsedNext === false || $this->originOf($parsedNext) !== $origin) {
                        continue;
                    }
                    $normNext = $this->normalizeUrl($nextUrl);
                    if (!isset($visited[$normNext]) && !$this->isBinaryAssetUrl($normNext)) {
                        $queue[] = ['url' => $normNext, 'depth' => $depth + 1];
                    }
                }
            }

            // Discover and fetch same-origin compiled JS bundles
            if ($scanLinkedScripts && count($visitedScripts) < $maxLinkedScripts) {
                foreach ($this->extractScripts($response['body'], $url) as $scriptUrl) {
                    if (count($visitedScripts) >= $maxLinkedScripts) {
                        break;
                    }
                    $parsedScript = parse_url($scriptUrl);
                    if ($parsedScript === false || $this->originOf($parsedScript) !== $origin) {
                        continue;
                    }
                    $normScript = $this->normalizeUrl($scriptUrl);
                    if (isset($visitedScripts[$normScript])) {
                        continue;
                    }
                    $visitedScripts[$normScript] = true;

                    $scriptRes = $this->fetch($normScript, $liveCfg);
                    if ($scriptRes['error'] === null && $scriptRes['status'] >= 200 && $scriptRes['status'] < 300) {
                        $targets[] = new ScanTarget(
                            identifier: $normScript,
                            relativePath: $normScript,
                            type: TargetType::LivePage,
                            language: 'javascript',
                            content: $scriptRes['body'],
                            metadata: [
                                'url' => $normScript,
                                'status' => $scriptRes['status'],
                                'headers' => $scriptRes['headers'],
                                'set_cookies' => $scriptRes['set_cookies'],
                                'content_type' => $scriptRes['headers']['content-type'] ?? 'application/javascript',
                                'probe_kind' => 'linked_script',
                            ],
                        );
                    }
                }
            }
        }

        // Probe sensitive paths on the root origin (GET only, non-destructive)
        if ((bool) ($liveCfg['check_sensitive_paths'] ?? true)) {
            $sensitivePaths = (array) ($liveCfg['sensitive_paths'] ?? []);
            foreach ($sensitivePaths as $probePath) {
                $cleanPath = '/' . ltrim((string) $probePath, '/');
                $probeUrl = rtrim($origin, '/') . $cleanPath;

                $probeRes = $this->fetch($probeUrl, array_merge($liveCfg, ['follow_redirects' => false]));
                if ($probeRes['error'] !== null) {
                    continue;
                }

                $targets[] = new ScanTarget(
                    identifier: $probeUrl,
                    relativePath: $probeUrl,
                    type: TargetType::LivePage,
                    language: 'text',
                    content: substr($probeRes['body'], 0, 16384),
                    metadata: [
                        'url' => $probeUrl,
                        'status' => $probeRes['status'],
                        'headers' => $probeRes['headers'],
                        'set_cookies' => $probeRes['set_cookies'],
                        'content_type' => $probeRes['headers']['content-type'] ?? 'text/plain',
                        'probe_kind' => 'sensitive_path',
                        'probe_path' => $cleanPath,
                    ],
                );
            }
        }

        return [
            'targets' => $targets,
            'errors' => $errors,
        ];
    }

    /**
     * @param array<string, mixed> $options
     * @return array{status: int, headers: array<string, string>, set_cookies: list<string>, body: string, error: ?string}
     */
    private function fetch(string $url, array $options): array
    {
        if (function_exists('curl_init')) {
            return $this->fetchWithCurl($url, $options);
        }

        return $this->fetchWithStreams($url, $options);
    }

    /**
     * @param array<string, mixed> $options
     * @return array{status: int, headers: array<string, string>, set_cookies: list<string>, body: string, error: ?string}
     */
    private function fetchWithCurl(string $url, array $options): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => 'Unable to initialize cURL'];
        }

        $headers = [];
        $setCookies = [];
        $customHeaders = [];
        foreach ((array) ($options['headers'] ?? []) as $k => $v) {
            $customHeaders[] = is_string($k) ? sprintf('%s: %s', $k, (string) $v) : (string) $v;
        }

        $verifyTls = (bool) ($options['verify_tls'] ?? true);
        $timeout = max(1, (int) ($options['timeout'] ?? 10));

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => (bool) ($options['follow_redirects'] ?? true),
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_USERAGENT => (string) ($options['user_agent'] ?? 'SentinelAudit/1.0'),
            CURLOPT_SSL_VERIFYPEER => $verifyTls,
            CURLOPT_SSL_VERIFYHOST => $verifyTls ? 2 : 0,
            CURLOPT_ENCODING => '',
            CURLOPT_HTTPHEADER => $customHeaders,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$headers, &$setCookies): int {
                $len = strlen($headerLine);
                $trimmed = trim($headerLine);
                // Reset headers on redirect so final response headers are recorded accurately
                if (str_starts_with(strtoupper($trimmed), 'HTTP/')) {
                    $headers = [];
                    $setCookies = [];

                    return $len;
                }
                $colonPos = strpos($trimmed, ':');
                if ($colonPos !== false) {
                    $name = strtolower(trim(substr($trimmed, 0, $colonPos)));
                    $val = trim(substr($trimmed, $colonPos + 1));
                    if ($name === 'set-cookie') {
                        $setCookies[] = $val;
                    } else {
                        $headers[$name] = isset($headers[$name]) ? $headers[$name] . ', ' . $val : $val;
                    }
                }

                return $len;
            },
        ]);

        $body = curl_exec($ch);
        if ($body === false) {
            $err = curl_error($ch) ?: 'Unknown cURL error';

            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => $err];
        }

        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        return [
            'status' => $status,
            'headers' => $headers,
            'set_cookies' => $setCookies,
            'body' => is_string($body) ? $body : '',
            'error' => null,
        ];
    }

    /**
     * @param array<string, mixed> $options
     * @return array{status: int, headers: array<string, string>, set_cookies: list<string>, body: string, error: ?string}
     */
    private function fetchWithStreams(string $url, array $options): array
    {
        $headerLines = [
            'User-Agent: ' . (string) ($options['user_agent'] ?? 'SentinelAudit/1.0'),
        ];
        foreach ((array) ($options['headers'] ?? []) as $k => $v) {
            $headerLines[] = is_string($k) ? sprintf('%s: %s', $k, (string) $v) : (string) $v;
        }

        $verifyTls = (bool) ($options['verify_tls'] ?? true);
        $context = stream_context_create([
            'http' => [
                'method' => 'GET',
                'timeout' => max(1, (int) ($options['timeout'] ?? 10)),
                'ignore_errors' => true,
                'follow_location' => (bool) ($options['follow_redirects'] ?? true) ? 1 : 0,
                'header' => implode("\r\n", $headerLines),
            ],
            'ssl' => [
                'verify_peer' => $verifyTls,
                'verify_peer_name' => $verifyTls,
            ],
        ]);

        $body = @file_get_contents($url, false, $context);
        if ($body === false) {
            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => 'Failed to fetch URL via stream wrapper'];
        }

        $rawHeaders = function_exists('http_get_last_response_headers')
            ? (http_get_last_response_headers() ?: [])
            : [];

        $status = 200;
        $headers = [];
        $setCookies = [];
        foreach ($rawHeaders as $line) {
            if (preg_match('/^HTTP\/\S+\s+(\d{3})/', $line, $m) === 1) {
                $status = (int) $m[1];
                $headers = [];
                $setCookies = [];
                continue;
            }
            $colonPos = strpos($line, ':');
            if ($colonPos !== false) {
                $name = strtolower(trim(substr($line, 0, $colonPos)));
                $val = trim(substr($line, $colonPos + 1));
                if ($name === 'set-cookie') {
                    $setCookies[] = $val;
                } else {
                    $headers[$name] = $val;
                }
            }
        }

        return [
            'status' => $status,
            'headers' => $headers,
            'set_cookies' => $setCookies,
            'body' => $body,
            'error' => null,
        ];
    }

    /**
     * @return list<string>
     */
    private function extractLinks(string $html, string $baseUrl): array
    {
        $urls = [];
        if (preg_match_all('/<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $html, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $href = trim((isset($match[1]) && $match[1] !== '') ? $match[1] : ($match[2] ?? ''));
                $resolved = $this->resolveUrl($href, $baseUrl);
                if ($resolved !== null) {
                    $urls[] = $resolved;
                }
            }
        }

        return array_values(array_unique($urls));
    }

    /**
     * @return list<string>
     */
    private function extractScripts(string $html, string $baseUrl): array
    {
        $urls = [];
        if (preg_match_all('/<script\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $html, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $src = trim((isset($match[1]) && $match[1] !== '') ? $match[1] : ($match[2] ?? ''));
                $resolved = $this->resolveUrl($src, $baseUrl);
                if ($resolved !== null) {
                    $urls[] = $resolved;
                }
            }
        }

        return array_values(array_unique($urls));
    }

    private function resolveUrl(string $ref, string $baseUrl): ?string
    {
        if ($ref === '' || str_starts_with($ref, '#') || preg_match('/^(?:mailto|tel|javascript|data):/i', $ref) === 1) {
            return null;
        }

        if (preg_match('/^https?:\/\//i', $ref) === 1) {
            return $ref;
        }

        $base = parse_url($baseUrl);
        if ($base === false || !isset($base['scheme'], $base['host'])) {
            return null;
        }

        $origin = $this->originOf($base);

        if (str_starts_with($ref, '//')) {
            return $base['scheme'] . ':' . $ref;
        }

        if (str_starts_with($ref, '/')) {
            return $origin . $ref;
        }

        $basePath = $base['path'] ?? '/';
        $dir = str_ends_with($basePath, '/') ? $basePath : dirname($basePath) . '/';
        if ($dir === '//') {
            $dir = '/';
        }

        return $origin . $dir . $ref;
    }

    /**
     * @param array<string, mixed> $parsed
     */
    private function originOf(array $parsed): string
    {
        $scheme = strtolower((string) ($parsed['scheme'] ?? 'http'));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        $port = isset($parsed['port']) ? ':' . $parsed['port'] : '';

        return $scheme . '://' . $host . $port;
    }

    private function normalizeUrl(string $url): string
    {
        $hashPos = strpos($url, '#');
        if ($hashPos !== false) {
            $url = substr($url, 0, $hashPos);
        }

        return $url;
    }

    private function isBinaryAssetUrl(string $url): bool
    {
        $path = strtolower((string) parse_url($url, PHP_URL_PATH));

        return preg_match('/\.(?:png|jpe?g|gif|webp|svg|ico|pdf|zip|gz|tar|mp4|mp3|woff2?|ttf|eot|css)$/', $path) === 1;
    }
}
