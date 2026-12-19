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
    private const MAX_REDIRECTS = 5;
    private const MAX_RESPONSE_BYTES = 2097152; // 2 MiB
    private const MAX_URL_LENGTH = 8192;
    private const MAX_XSS_PROBES = 20;
    private const MAX_STATIC_ALIAS_PREFIXES = 3;
    private const MAX_ROBOTS_ROUTES = 10;
    private const MAX_SITEMAP_ROUTES = 10;

    /** @var list<string> */
    private const AUTH_REQUEST_HEADERS = [
        'authorization',
        'cookie',
        'x-api-key',
        'x-auth-token',
        'x-access-token',
    ];

    /** @var list<string> */
    private const OPENAPI_DISCOVERY_PATHS = [
        '/openapi.json',
        '/swagger.json',
        '/api/openapi.json',
        '/docs/api-docs.json',
        '/v3/api-docs',
    ];

    /** @var list<string> */
    private const FALLBACK_API_DISCOVERY_PATHS = [
        '/api',
        '/api/v1',
        '/api/health',
        '/api/status',
        '/api/users',
        '/api/me',
        '/api/config',
        '/api/docs',
        '/web',
        '/graphql',
    ];

    /**
     * Strictly bounded, read-only dotfile-normalization and proxy-bypass verification probes
     * sent with raw unnormalized paths (`CURLOPT_PATH_AS_IS`) against authorized targets.
     *
     * @var list<string>
     */
    private const DOTFILE_NORMALIZATION_PROBES = [
        '/%2eenv',
        '/.%65nv',
        '/%2e%65%6e%76',
        '/..%2f.env',
        '/%2e%2e/%2e%2e/.env',
        '/%252e%252e%252f.env',
        '/..;/.env',
        '/../../../../../..//.env',
    ];

    /** @var list<string> */
    private const SENSITIVE_CROSS_ORIGIN_HEADERS = [
        'authorization',
        'cookie',
        'proxy-authorization',
        'x-api-key',
        'x-auth-token',
        'x-access-token',
    ];

    /** @var list<string> */
    private const CLOUD_METADATA_HOSTS = [
        '169.254.169.254',
        '169.254.170.2',
        '100.100.100.200',
        'fd00:ec2::254',
        'metadata.google.internal',
        'metadata.goog',
        'metadata',
    ];

    /** @var callable|null */
    private $dnsResolver;

    /**
     * @param callable|null $dnsResolver Optional callable(string $host): list<string> for deterministic DNS testing
     */
    public function __construct(?callable $dnsResolver = null)
    {
        $this->dnsResolver = $dnsResolver;
    }

    /**
     * Strictly parses and validates an HTTP(S) URL before passing it to parse_url() or HTTP clients.
     * Rejects backslashes, control chars, whitespace, userinfo (@), non-http(s) schemes,
     * and authority parser differentials.
     *
     * @return array{
     *   scheme: string,
     *   host: string,
     *   raw_host: string,
     *   port: ?int,
     *   path: string,
     *   query: ?string,
     *   is_ipv6: bool
     * }|null
     */
    public static function parseAndValidateUrl(string $url): ?array
    {
        if ($url === '' || strlen($url) > self::MAX_URL_LENGTH) {
            return null;
        }

        // Reject backslashes, ASCII control chars, whitespace, and DEL before parse_url()
        if (preg_match('/[\\\\\x00-\x20\x7F]/', $url) === 1) {
            return null;
        }

        if (preg_match('/^(https?):\/\/([^\/?#]*)(.*)$/i', $url, $m) !== 1) {
            return null;
        }

        $rawScheme = strtolower($m[1]);
        $rawAuthority = $m[2];

        // Reject empty authority or any userinfo (@) in authority to eliminate parser differentials
        if ($rawAuthority === '' || str_contains($rawAuthority, '@')) {
            return null;
        }

        $parsed = parse_url($url);
        if (!is_array($parsed) || !isset($parsed['scheme'], $parsed['host'])) {
            return null;
        }

        if (isset($parsed['user']) || isset($parsed['pass'])) {
            return null;
        }

        $scheme = strtolower((string) $parsed['scheme']);
        if ($scheme !== $rawScheme || !in_array($scheme, ['http', 'https'], true)) {
            return null;
        }

        $parsedHost = (string) $parsed['host'];
        if ($parsedHost === '') {
            return null;
        }

        $port = null;
        if (array_key_exists('port', $parsed)) {
            $port = (int) $parsed['port'];
            if ($port < 1 || $port > 65535) {
                return null;
            }
        }

        // Verify raw authority exactly equals parsed host[:port]
        $expectedAuthority = $port !== null ? ($parsedHost . ':' . $port) : $parsedHost;
        if (strtolower($rawAuthority) !== strtolower($expectedAuthority)) {
            return null;
        }

        $isIpv6 = false;
        $normalizedHost = strtolower($parsedHost);

        if (str_starts_with($normalizedHost, '[') || str_ends_with($normalizedHost, ']')) {
            if (!str_starts_with($normalizedHost, '[') || !str_ends_with($normalizedHost, ']')) {
                return null;
            }
            $inner = substr($normalizedHost, 1, -1);
            if ($inner === '' || str_contains($inner, '%') || filter_var($inner, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return null;
            }
            $isIpv6 = true;
            $normalizedHost = $inner;
        } elseif (str_contains($normalizedHost, ':')) {
            // Unbracketed IPv6 or malformed host
            return null;
        } elseif (preg_match('/^[0-9.]+$/', $normalizedHost) === 1 || preg_match('/^0x[0-9a-f]+$/i', $normalizedHost) === 1) {
            // Strictly require dotted-quad IPv4 without octal/short/decimal IP obfuscation
            if (
                preg_match('/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/', $normalizedHost) !== 1
                || filter_var($normalizedHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false
            ) {
                return null;
            }
        } else {
            // Strict RFC 1123 hostname validation (also reject octal/hex IPv4 dotted forms like 0177.0.0.1 or 0x7f.0.0.1)
            if (
                strlen($normalizedHost) > 253
                || preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/', $normalizedHost) !== 1
            ) {
                return null;
            }
            $labels = explode('.', $normalizedHost);
            $allNumericLike = true;
            foreach ($labels as $label) {
                if (preg_match('/^(?:0x[0-9a-f]+|[0-9]+)$/i', $label) !== 1) {
                    $allNumericLike = false;
                    break;
                }
            }
            if ($allNumericLike) {
                return null;
            }
        }

        return [
            'scheme' => $scheme,
            'host' => $normalizedHost,
            'raw_host' => $isIpv6 ? ('[' . $normalizedHost . ']') : $normalizedHost,
            'port' => $port,
            'path' => isset($parsed['path']) && is_string($parsed['path']) && $parsed['path'] !== '' ? $parsed['path'] : '/',
            'query' => isset($parsed['query']) && is_string($parsed['query']) ? $parsed['query'] : null,
            'is_ipv6' => $isIpv6,
        ];
    }

    /**
     * Returns true ONLY for strict local loopback hosts where live DAST scanning does not target
     * an external remote domain:
     *   - localhost, 127.0.0.0/8, ::1 / [::1] (always local, works offline)
     *   - *.localhost and *.test ONLY when DNS confirms ALL resolved A/AAAA records are loopback
     * Wildcard 0.0.0.0, mDNS *.local, private LAN IPs, and cloud metadata IPs are NOT local.
     */
    public static function isLocalTargetUrl(string $url, ?callable $dnsResolver = null): bool
    {
        $parsed = self::parseAndValidateUrl($url);
        if ($parsed === null) {
            return false;
        }

        $host = $parsed['host'];
        if ($host === 'localhost' || self::isLoopbackIp($host)) {
            return true;
        }

        if (str_ends_with($host, '.localhost') || str_ends_with($host, '.test')) {
            return self::resolveVerifiedLoopbackIps($host, $dnsResolver) !== [];
        }

        return false;
    }

    /**
     * Returns true when scanning this URL requires explicit user authorization confirmation
     * (`--authorized` or `live.authorized = true`).
     */
    public static function requiresAuthorizationConfirmation(string $url, Config $config, ?callable $dnsResolver = null): bool
    {
        if ((bool) ($config->live['authorized'] ?? false)) {
            return false;
        }

        return !self::isLocalTargetUrl($url, $dnsResolver);
    }

    /**
     * @param list<string|array{path: string, source?: string, route_source?: string, route_group?: string}> $seedRoutes
     * @return array{targets: list<ScanTarget>, errors: list<string>}
     */
    public function collect(string $seedUrl, Config $config, array $seedRoutes = []): array
    {
        $parsedSeed = self::parseAndValidateUrl($seedUrl);
        if ($parsedSeed === null) {
            return [
                'targets' => [],
                'errors' => [sprintf('Invalid URL provided for live scan: %s', $seedUrl)],
            ];
        }

        if (self::requiresAuthorizationConfirmation($seedUrl, $config, $this->dnsResolver)) {
            return [
                'targets' => [],
                'errors' => [sprintf(
                    'Live scan blocked for remote target "%s": explicit authorization is required. Only scan systems you own or have written consent to test (re-run with --authorized or set live.authorized=true; see LEGAL.md).',
                    $seedUrl
                )],
            ];
        }

        $liveCfg = $config->live;
        $headerCheck = $this->validateRequestOptions($liveCfg);
        if ($headerCheck !== null) {
            return [
                'targets' => [],
                'errors' => [$headerCheck],
            ];
        }

        $origin = $this->originOf($parsedSeed);
        if ($origin === '') {
            return [
                'targets' => [],
                'errors' => [sprintf('Invalid URL origin for live scan: %s', $seedUrl)],
            ];
        }

        $maxPages = max(1, (int) ($liveCfg['max_pages'] ?? 15));
        $maxDepth = max(0, (int) ($liveCfg['max_depth'] ?? 2));
        $rateLimitMs = max(0, (int) ($liveCfg['rate_limit_ms'] ?? 100));
        $scanLinkedScripts = (bool) ($liveCfg['scan_linked_scripts'] ?? true);
        $maxLinkedScripts = max(0, (int) ($liveCfg['max_linked_scripts'] ?? 10));
        $maxXssProbes = max(0, (int) ($liveCfg['max_xss_probes'] ?? self::MAX_XSS_PROBES));
        $discoverRoutes = (bool) ($liveCfg['discover_routes'] ?? true);
        $maxDiscoveredRoutes = max(0, (int) ($liveCfg['max_discovered_routes'] ?? 25));
        $probeParameterized = (bool) ($liveCfg['probe_parameterized_routes'] ?? true);
        $maxTotalQueueVisits = $maxPages + $maxDiscoveredRoutes;

        $requestHadAuth = $this->hasAuthHeaders((array) ($liveCfg['headers'] ?? []));
        $rootRequiredAuth = false;
        $seedStatus = 0;
        $discoveryRan = false;

        $targets = [];
        $errors = [];
        $visited = [];
        $queuedUrls = [];
        $visitedScripts = [];
        /** @var array<string, string> $staticAssetPrefixes */
        $staticAssetPrefixes = [];
        $xssProbesSent = 0;
        $pagesVisited = 0;
        $routesVisited = 0;

        $normSeedUrl = $this->normalizeUrl($seedUrl);
        $queuedUrls[$normSeedUrl] = true;
        if ($parsedSeed['path'] === '/' && $parsedSeed['query'] === null) {
            $queuedUrls[rtrim($origin, '/') . '/'] = true;
        }

        /** @var list<array{url: string, depth: int, probe_kind: string, discovered_from: ?string, route_source: ?string, route_group: ?string, is_seed: bool}> $queue */
        $queue = [[
            'url' => $seedUrl,
            'depth' => 0,
            'probe_kind' => 'page',
            'discovered_from' => null,
            'route_source' => null,
            'route_group' => null,
            'is_seed' => true,
        ]];

        // Enqueue repo/explicit safe GET seed routes right behind the seed URL
        if ($seedRoutes !== [] && $maxDiscoveredRoutes > 0) {
            foreach ($seedRoutes as $seedRoute) {
                $rawPath = '';
                $source = 'repo_routes';
                $routeSource = null;
                $routeGroup = null;
                if (is_string($seedRoute)) {
                    $rawPath = $seedRoute;
                } elseif (is_array($seedRoute) && isset($seedRoute['path']) && is_string($seedRoute['path'])) {
                    $rawPath = $seedRoute['path'];
                    if (isset($seedRoute['source']) && is_string($seedRoute['source']) && trim($seedRoute['source']) !== '') {
                        $source = trim($seedRoute['source']);
                    }
                    if (isset($seedRoute['route_source']) && is_string($seedRoute['route_source']) && trim($seedRoute['route_source']) !== '') {
                        $routeSource = trim($seedRoute['route_source']);
                    }
                    if (isset($seedRoute['route_group']) && is_string($seedRoute['route_group']) && trim($seedRoute['route_group']) !== '') {
                        $routeGroup = strtolower(trim($seedRoute['route_group']));
                    }
                } else {
                    continue;
                }

                if (!LiveRouteExtractor::isSafeGetProbePath($rawPath)) {
                    continue;
                }
                $probeUrl = $this->buildSameOriginProbeUrl($origin, $rawPath);
                if ($probeUrl === null || isset($queuedUrls[$probeUrl])) {
                    continue;
                }
                $queuedUrls[$probeUrl] = true;
                $queue[] = [
                    'url' => $probeUrl,
                    'depth' => 1,
                    'probe_kind' => 'route_probe',
                    'discovered_from' => $source,
                    'route_source' => $routeSource,
                    'route_group' => $routeGroup,
                    'is_seed' => false,
                ];
            }
        }

        while ($queue !== [] && count($visited) < $maxTotalQueueVisits) {
            $item = array_shift($queue);
            $url = $this->normalizeUrl($item['url']);
            $depth = $item['depth'];
            $probeKind = $item['probe_kind'];
            $discoveredFrom = $item['discovered_from'];
            $routeSource = $item['route_source'] ?? null;
            $routeGroup = $item['route_group'] ?? null;
            $isSeedItem = $item['is_seed'];
            $isPageItem = ($probeKind === 'page');

            if ($isPageItem && $pagesVisited >= $maxPages) {
                continue;
            }
            if (!$isPageItem && $routesVisited >= $maxDiscoveredRoutes) {
                continue;
            }

            if (isset($visited[$url])) {
                continue;
            }
            $visited[$url] = true;
            if ($isPageItem) {
                $pagesVisited++;
            } else {
                $routesVisited++;
            }

            if (count($visited) > 1 && $rateLimitMs > 0) {
                usleep($rateLimitMs * 1000);
            }

            $response = $this->fetch($url, $liveCfg, $config);
            if ($response['error'] !== null) {
                $errors[] = sprintf('HTTP request failed for %s: %s', $url, $response['error']);
                continue;
            }

            $finalUrl = (is_string($response['final_url'] ?? null) && $response['final_url'] !== '')
                ? $response['final_url']
                : $url;
            $normFinalUrl = $this->normalizeUrl($finalUrl);
            if ($normFinalUrl !== $url) {
                $visited[$normFinalUrl] = true;
            }

            if ($isSeedItem) {
                $seedStatus = (int) $response['status'];
                $seedInitialStatus = (int) ($response['initial_status'] ?? $seedStatus);
                $parsedFinal = self::parseAndValidateUrl($finalUrl);
                $finalPath = $parsedFinal !== null ? $parsedFinal['path'] : '';
                $redirectedToAuth = $normFinalUrl !== $url && $this->isAuthRedirectPath($finalPath);

                if (!$redirectedToAuth && in_array($seedStatus, [301, 302, 303, 307, 308], true)) {
                    $locHeader = (string) ($response['headers']['location'] ?? '');
                    if ($locHeader !== '') {
                        $resolvedLoc = $this->resolveUrl(trim($locHeader), $url);
                        if ($resolvedLoc !== null) {
                            $parsedLoc = self::parseAndValidateUrl($resolvedLoc);
                            if ($parsedLoc !== null && $this->isAuthRedirectPath($parsedLoc['path'])) {
                                $redirectedToAuth = true;
                            }
                        }
                    }
                }

                if ($seedStatus === 401 || $seedStatus === 403 || $redirectedToAuth) {
                    $rootRequiredAuth = true;
                    if ($seedStatus !== 401 && $seedStatus !== 403 && $seedInitialStatus > 0) {
                        $seedStatus = $seedInitialStatus;
                    }
                }
            }

            $rawContentType = strtolower(trim((string) ($response['headers']['content-type'] ?? '')));
            if ($rawContentType !== '') {
                if (str_contains($rawContentType, 'javascript') || str_contains($rawContentType, 'ecmascript')) {
                    $language = 'javascript';
                } elseif (str_contains($rawContentType, 'json')) {
                    $language = 'json';
                } elseif (str_contains($rawContentType, 'xml') && !str_contains($rawContentType, 'xhtml')) {
                    $language = 'xml';
                } else {
                    $language = 'html';
                }
            } else {
                $trimmedBody = ltrim($response['body']);
                if (str_starts_with($trimmedBody, '{') || str_starts_with($trimmedBody, '[')) {
                    $language = 'json';
                } elseif (preg_match('/^<\?xml\b/i', $trimmedBody) === 1) {
                    $language = 'xml';
                } else {
                    $language = 'html';
                }
            }

            $targetMeta = [
                'url' => $url,
                'final_url' => $finalUrl,
                'status' => $response['status'],
                'headers' => $response['headers'],
                'set_cookies' => $response['set_cookies'],
                'content_type' => $rawContentType,
                'probe_kind' => $probeKind,
                'request_had_auth' => $requestHadAuth,
                'root_required_auth' => $rootRequiredAuth,
            ];
            if ($discoveredFrom !== null && $discoveredFrom !== '') {
                $targetMeta['discovered_from'] = $discoveredFrom;
            }
            if ($routeSource !== null && $routeSource !== '') {
                $targetMeta['route_source'] = $routeSource;
            }
            if ($routeGroup !== null && $routeGroup !== '') {
                $targetMeta['route_group'] = $routeGroup;
            }

            $targets[] = new ScanTarget(
                $url,
                $url,
                TargetType::livePage(),
                $language,
                $response['body'],
                $targetMeta
            );

            $sameOriginLinksOnPage = 0;
            $isHtmlResponse = str_contains($rawContentType, 'html')
                || ($rawContentType === '' && $language === 'html');

            if ($isHtmlResponse) {
                // Non-destructive reflected XSS canary probe on crawled GET URLs with query parameters (capped per scan)
                if (
                    (bool) ($liveCfg['check_reflected_xss'] ?? true)
                    && $xssProbesSent < $maxXssProbes
                ) {
                    $parsedCur = self::parseAndValidateUrl($finalUrl);
                    if (
                        $parsedCur !== null
                        && $this->originOf($parsedCur) === $origin
                        && $parsedCur['query'] !== null
                        && $parsedCur['query'] !== ''
                    ) {
                        parse_str($parsedCur['query'], $qParams);
                        $marker = 'sntlxss731';
                        $canary = $marker . '"\'<>';
                        $baseNoQuery = $this->originOf($parsedCur) . $parsedCur['path'];
                        foreach (array_keys($qParams) as $paramKey) {
                            if ($xssProbesSent >= $maxXssProbes) {
                                break;
                            }
                            $xssProbesSent++;
                            $probeParams = $qParams;
                            $probeParams[$paramKey] = $canary;
                            $probeUrl = $baseNoQuery . '?' . http_build_query($probeParams);
                            $xssRes = $this->fetch($probeUrl, $liveCfg, $config);
                            $xssRawContentType = strtolower(trim((string) ($xssRes['headers']['content-type'] ?? '')));
                            $xssTrimmedBody = ltrim($xssRes['body']);
                            $xssIsHtml = str_contains($xssRawContentType, 'html')
                                || ($xssRawContentType === '' && !str_starts_with($xssTrimmedBody, '{') && !str_starts_with($xssTrimmedBody, '[') && preg_match('/^<\?xml\b/i', $xssTrimmedBody) !== 1);
                            if ($xssRes['error'] === null && $xssIsHtml) {
                                $targets[] = new ScanTarget(
                                    $probeUrl,
                                    $finalUrl,
                                    TargetType::livePage(),
                                    'html',
                                    $xssRes['body'],
                                    [
                                        'url' => $finalUrl,
                                        'status' => $xssRes['status'],
                                        'headers' => $xssRes['headers'],
                                        'set_cookies' => $xssRes['set_cookies'],
                                        'content_type' => $xssRawContentType,
                                        'probe_kind' => 'xss_probe',
                                        'probe_param' => (string) $paramKey,
                                        'canary' => $canary,
                                        'canary_marker' => $marker,
                                        'request_had_auth' => $requestHadAuth,
                                        'root_required_auth' => $rootRequiredAuth,
                                    ]
                                );
                            }
                        }
                    }
                }

                // Discover same-origin links for crawling (resolved against post-redirect final_url)
                $extractedLinks = $this->extractLinks($response['body'], $finalUrl);
                foreach ($extractedLinks as $nextUrl) {
                    $parsedNext = self::parseAndValidateUrl($nextUrl);
                    if ($parsedNext === null || $this->originOf($parsedNext) !== $origin) {
                        continue;
                    }
                    $normNext = $this->normalizeUrl($nextUrl);
                    if ($this->isBinaryAssetUrl($normNext)) {
                        continue;
                    }
                    $sameOriginLinksOnPage++;
                    if ($depth < $maxDepth && !isset($visited[$normNext]) && !isset($queuedUrls[$normNext])) {
                        $queuedUrls[$normNext] = true;
                        $queue[] = [
                            'url' => $normNext,
                            'depth' => $depth + 1,
                            'probe_kind' => 'page',
                            'discovered_from' => 'crawl',
                            'route_source' => null,
                            'route_group' => null,
                            'is_seed' => false,
                        ];
                    }
                }

                // Discover top-level static asset directory prefixes (capped at 3) for Nginx off-by-slash alias checks
                if (count($staticAssetPrefixes) < self::MAX_STATIC_ALIAS_PREFIXES) {
                    $this->collectStaticAssetPrefixes($response['body'], $finalUrl, $origin, $staticAssetPrefixes);
                }

                // Discover and fetch same-origin compiled JS bundles (resolved against post-redirect final_url)
                if ($scanLinkedScripts && count($visitedScripts) < $maxLinkedScripts) {
                    foreach ($this->extractScripts($response['body'], $finalUrl) as $scriptUrl) {
                        if (count($visitedScripts) >= $maxLinkedScripts) {
                            break;
                        }
                        $parsedScript = self::parseAndValidateUrl($scriptUrl);
                        if ($parsedScript === null || $this->originOf($parsedScript) !== $origin) {
                            continue;
                        }
                        $normScript = $this->normalizeUrl($scriptUrl);
                        if (isset($visitedScripts[$normScript])) {
                            continue;
                        }
                        $visitedScripts[$normScript] = true;

                        $scriptRes = $this->fetch($normScript, $liveCfg, $config);
                        if ($scriptRes['error'] === null && $scriptRes['status'] >= 200 && $scriptRes['status'] < 300) {
                            $targets[] = new ScanTarget(
                                $normScript,
                                $normScript,
                                TargetType::livePage(),
                                'javascript',
                                $scriptRes['body'],
                                [
                                    'url' => $normScript,
                                    'status' => $scriptRes['status'],
                                    'headers' => $scriptRes['headers'],
                                    'set_cookies' => $scriptRes['set_cookies'],
                                    'content_type' => $scriptRes['headers']['content-type'] ?? 'application/javascript',
                                    'probe_kind' => 'linked_script',
                                    'request_had_auth' => $requestHadAuth,
                                    'root_required_auth' => $rootRequiredAuth,
                                ]
                            );
                        }
                    }
                }
            }

            // After seed hop 0 succeeds, emit auth notice if needed and run automatic URL-only discovery
            if ($isSeedItem) {
                if ($rootRequiredAuth && !$requestHadAuth) {
                    $errors[] = sprintf(
                        'Notice: Seed URL %s returned HTTP %d (authentication required). Sentinel continued probing discovered /web, /api, and sensitive paths unauthenticated; pass -H "Authorization: Bearer <token>" to also crawl authenticated UI pages.',
                        $seedUrl,
                        $seedStatus
                    );
                }

                if ($discoverRoutes && !$discoveryRan && $maxDiscoveredRoutes > 0) {
                    $discoveryRan = true;
                    $this->enqueueDiscoveredRoutes(
                        $origin,
                        $liveCfg,
                        $config,
                        $rateLimitMs,
                        $maxDiscoveredRoutes,
                        $probeParameterized,
                        $rootRequiredAuth || $sameOriginLinksOnPage === 0,
                        $visited,
                        $queuedUrls,
                        $queue
                    );
                }
            }
        }

        // Probe sensitive paths on the root origin (GET only, non-destructive)
        if ((bool) ($liveCfg['check_sensitive_paths'] ?? true)) {
            $sensitivePaths = (array) ($liveCfg['sensitive_paths'] ?? []);
            $probedPaths = [];
            foreach ($sensitivePaths as $probePath) {
                $cleanPath = '/' . ltrim((string) $probePath, '/');
                if (isset($probedPaths[$cleanPath])) {
                    continue;
                }
                $probedPaths[$cleanPath] = true;
                $probeUrl = rtrim($origin, '/') . $cleanPath;

                $probeRes = $this->fetch($probeUrl, array_merge($liveCfg, ['follow_redirects' => false]), $config);
                if ($probeRes['error'] !== null) {
                    continue;
                }

                $targets[] = new ScanTarget(
                    $probeUrl,
                    $probeUrl,
                    TargetType::livePage(),
                    'text',
                    substr($probeRes['body'], 0, 16384),
                    [
                        'url' => $probeUrl,
                        'status' => $probeRes['status'],
                        'headers' => $probeRes['headers'],
                        'set_cookies' => $probeRes['set_cookies'],
                        'content_type' => $probeRes['headers']['content-type'] ?? 'text/plain',
                        'probe_kind' => 'sensitive_path',
                        'probe_path' => $cleanPath,
                        'request_had_auth' => $requestHadAuth,
                        'root_required_auth' => $rootRequiredAuth,
                    ]
                );
            }

            if ((bool) ($liveCfg['check_traversal_probes'] ?? true)) {
                $traversalPaths = self::DOTFILE_NORMALIZATION_PROBES;
                foreach (array_values($staticAssetPrefixes) as $prefix) {
                    $traversalPaths[] = '/' . $prefix . '../.env';
                }

                foreach ($traversalPaths as $rawProbePath) {
                    if (isset($probedPaths[$rawProbePath])) {
                        continue;
                    }
                    $probedPaths[$rawProbePath] = true;
                    $probeUrl = rtrim($origin, '/') . $rawProbePath;

                    $probeRes = $this->fetch(
                        $probeUrl,
                        array_merge($liveCfg, ['follow_redirects' => false, 'raw_path' => true]),
                        $config
                    );
                    if ($probeRes['error'] !== null) {
                        continue;
                    }

                    $targets[] = new ScanTarget(
                        $probeUrl,
                        $probeUrl,
                        TargetType::livePage(),
                        'text',
                        substr($probeRes['body'], 0, 16384),
                        [
                            'url' => $probeUrl,
                            'status' => $probeRes['status'],
                            'headers' => $probeRes['headers'],
                            'set_cookies' => $probeRes['set_cookies'],
                            'content_type' => $probeRes['headers']['content-type'] ?? 'text/plain',
                            'probe_kind' => 'sensitive_path',
                            'probe_path' => $rawProbePath,
                            'traversal_probe' => true,
                            'request_had_auth' => $requestHadAuth,
                            'root_required_auth' => $rootRequiredAuth,
                        ]
                    );
                }
            }
        }

        // Backfill auth context flags uniformly across all collected live targets
        foreach ($targets as $target) {
            $target->metadata['request_had_auth'] = $requestHadAuth;
            $target->metadata['root_required_auth'] = $rootRequiredAuth;
        }

        return [
            'targets' => $targets,
            'errors' => $errors,
        ];
    }

    /**
     * Runs bounded, read-only automatic URL-only route discovery (OpenAPI/Swagger JSON,
     * /robots.txt, /sitemap.xml, and common API/web entrypoints when root requires auth or has zero links).
     *
     * @param array<string, mixed> $liveCfg
     * @param array<string, bool> $visited
     * @param array<string, bool> $queuedUrls
     * @param list<array{url: string, depth: int, probe_kind: string, discovered_from: ?string, route_source: ?string, route_group: ?string, is_seed: bool}> $queue
     */
    private function enqueueDiscoveredRoutes(
        string $origin,
        array $liveCfg,
        Config $config,
        int $rateLimitMs,
        int $maxDiscoveredRoutes,
        bool $probeParameterized,
        bool $includeFallbackApiProbes,
        array $visited,
        array &$queuedUrls,
        array &$queue
    ): void {
        $probeOptions = array_merge($liveCfg, ['follow_redirects' => false]);

        // 1. OpenAPI / Swagger JSON discovery endpoints (highest signal)
        foreach (self::OPENAPI_DISCOVERY_PATHS as $specPath) {
            $specUrl = $this->buildSameOriginProbeUrl($origin, $specPath);
            if ($specUrl === null) {
                continue;
            }
            if ($rateLimitMs > 0) {
                usleep($rateLimitMs * 1000);
            }
            $specRes = $this->fetch($specUrl, $probeOptions, $config);
            if ($specRes['error'] !== null || $specRes['status'] !== 200) {
                continue;
            }
            $trimmedBody = ltrim($specRes['body']);
            if (!str_starts_with($trimmedBody, '{')) {
                continue;
            }
            if (!str_contains($trimmedBody, '"paths"') || (!str_contains($trimmedBody, '"openapi"') && !str_contains($trimmedBody, '"swagger"'))) {
                continue;
            }
            $decoded = json_decode($trimmedBody, true);
            if (!is_array($decoded) || (!isset($decoded['openapi']) && !isset($decoded['swagger'])) || !isset($decoded['paths']) || !is_array($decoded['paths'])) {
                continue;
            }

            $extracted = LiveRouteExtractor::extractFromOpenApiArray($decoded, $maxDiscoveredRoutes, $probeParameterized, 'openapi', $specPath, 'api');
            foreach ($extracted as $entry) {
                $candidateUrl = $this->buildSameOriginProbeUrl($origin, $entry['path']);
                if ($candidateUrl === null || isset($visited[$candidateUrl]) || isset($queuedUrls[$candidateUrl])) {
                    continue;
                }
                $queuedUrls[$candidateUrl] = true;
                $queue[] = [
                    'url' => $candidateUrl,
                    'depth' => 1,
                    'probe_kind' => 'route_probe',
                    'discovered_from' => 'openapi',
                    'route_source' => $specPath,
                    'route_group' => 'api',
                    'is_seed' => false,
                ];
            }

            if ($extracted !== []) {
                break;
            }
        }

        // 2. Compact fallback API/web entrypoints when root required auth or yielded zero same-origin links
        if ($includeFallbackApiProbes) {
            foreach (self::FALLBACK_API_DISCOVERY_PATHS as $fallbackPath) {
                $candidateUrl = $this->buildSameOriginProbeUrl($origin, $fallbackPath);
                if ($candidateUrl === null || isset($visited[$candidateUrl]) || isset($queuedUrls[$candidateUrl])) {
                    continue;
                }
                $isApiFallback = $fallbackPath === '/api'
                    || str_starts_with($fallbackPath, '/api/')
                    || $fallbackPath === '/graphql';
                $queuedUrls[$candidateUrl] = true;
                $queue[] = [
                    'url' => $candidateUrl,
                    'depth' => 1,
                    'probe_kind' => 'api_discovery',
                    'discovered_from' => 'fallback_discovery',
                    'route_source' => null,
                    'route_group' => $isApiFallback ? 'api' : 'web',
                    'is_seed' => false,
                ];
            }
        }

        // 3. /robots.txt Allow/Disallow safe path discovery (bounded, GET only, no redirects)
        $robotsUrl = $this->buildSameOriginProbeUrl($origin, '/robots.txt');
        if ($robotsUrl !== null) {
            if ($rateLimitMs > 0) {
                usleep($rateLimitMs * 1000);
            }
            $robotsRes = $this->fetch($robotsUrl, $probeOptions, $config);
            if ($robotsRes['error'] === null && $robotsRes['status'] >= 200 && $robotsRes['status'] < 300 && !$this->looksLikeHtmlBody($robotsRes['body'])) {
                $robotsAdded = 0;
                $lines = preg_split('/\R/', $robotsRes['body']) ?: [];
                foreach ($lines as $line) {
                    if ($robotsAdded >= self::MAX_ROBOTS_ROUTES) {
                        break;
                    }
                    if (preg_match('/^\s*(?:Allow|Disallow)\s*:\s*([^\s#]+)/i', $line, $m) !== 1) {
                        continue;
                    }
                    $rawPath = trim($m[1]);
                    if ($rawPath === '' || $rawPath === '/' || !LiveRouteExtractor::isSafeGetProbePath($rawPath)) {
                        continue;
                    }
                    $candidateUrl = $this->buildSameOriginProbeUrl($origin, $rawPath);
                    if ($candidateUrl === null || isset($visited[$candidateUrl]) || isset($queuedUrls[$candidateUrl]) || $this->isBinaryAssetUrl($candidateUrl)) {
                        continue;
                    }
                    $queuedUrls[$candidateUrl] = true;
                    $queue[] = [
                        'url' => $candidateUrl,
                        'depth' => 1,
                        'probe_kind' => 'route_probe',
                        'discovered_from' => 'robots',
                        'route_source' => '/robots.txt',
                        'route_group' => null,
                        'is_seed' => false,
                    ];
                    $robotsAdded++;
                }
            }
        }

        // 4. /sitemap.xml same-origin <loc> discovery (capped at 10, GET only, no redirects)
        $sitemapUrl = $this->buildSameOriginProbeUrl($origin, '/sitemap.xml');
        if ($sitemapUrl !== null) {
            if ($rateLimitMs > 0) {
                usleep($rateLimitMs * 1000);
            }
            $sitemapRes = $this->fetch($sitemapUrl, $probeOptions, $config);
            if ($sitemapRes['error'] === null && $sitemapRes['status'] >= 200 && $sitemapRes['status'] < 300 && stripos($sitemapRes['body'], '<loc>') !== false) {
                $sitemapAdded = 0;
                if (preg_match_all('/<loc>\s*([^<\s]+)\s*<\/loc>/i', $sitemapRes['body'], $locMatches)) {
                    foreach ($locMatches[1] as $rawLoc) {
                        if ($sitemapAdded >= self::MAX_SITEMAP_ROUTES) {
                            break;
                        }
                        $decodedLoc = html_entity_decode(trim($rawLoc), ENT_QUOTES | ENT_XML1, 'UTF-8');
                        $parsedLoc = self::parseAndValidateUrl($decodedLoc);
                        if ($parsedLoc === null || $this->originOf($parsedLoc) !== $origin) {
                            continue;
                        }
                        $locPathAndQuery = $parsedLoc['path']
                            . ($parsedLoc['query'] !== null && $parsedLoc['query'] !== '' ? ('?' . $parsedLoc['query']) : '');
                        if (!LiveRouteExtractor::isSafeGetProbePath($locPathAndQuery)) {
                            continue;
                        }
                        $normLoc = $this->normalizeUrl($decodedLoc);
                        if (isset($visited[$normLoc]) || isset($queuedUrls[$normLoc]) || $this->isBinaryAssetUrl($normLoc)) {
                            continue;
                        }
                        $queuedUrls[$normLoc] = true;
                        $queue[] = [
                            'url' => $normLoc,
                            'depth' => 1,
                            'probe_kind' => 'route_probe',
                            'discovered_from' => 'sitemap',
                            'route_source' => '/sitemap.xml',
                            'route_group' => null,
                            'is_seed' => false,
                        ];
                        $sitemapAdded++;
                    }
                }
            }
        }
    }

    /**
     * Validates a candidate relative route path and constructs a strictly same-origin URL.
     * Rejects schemes (`://`), protocol-relative prefixes (`//`), userinfo (`@`), CRLF/control chars,
     * backslashes, and any cross-origin authority confusion.
     */
    private function buildSameOriginProbeUrl(string $origin, string $rawPath): ?string
    {
        if (
            $rawPath === ''
            || preg_match('/[\x00-\x20\x7F\\\\]/', $rawPath) === 1
            || str_contains($rawPath, '://')
            || str_starts_with($rawPath, '//')
            || str_contains($rawPath, '@')
            || str_contains($rawPath, '#')
        ) {
            return null;
        }

        $cleanPath = '/' . ltrim($rawPath, '/');
        $candidate = rtrim($origin, '/') . $cleanPath;
        $parsed = self::parseAndValidateUrl($candidate);
        if ($parsed === null || $this->originOf($parsed) !== $origin) {
            return null;
        }

        return $this->normalizeUrl($candidate);
    }

    /**
     * @param array<int|string, mixed> $headers
     */
    private function hasAuthHeaders(array $headers): bool
    {
        foreach ($headers as $k => $v) {
            $name = '';
            $value = '';
            if (is_string($k)) {
                $name = strtolower(trim($k));
                $value = trim((string) $v);
            } else {
                $raw = (string) $v;
                $colonPos = strpos($raw, ':');
                if ($colonPos !== false) {
                    $name = strtolower(trim(substr($raw, 0, $colonPos)));
                    $value = trim(substr($raw, $colonPos + 1));
                }
            }

            if ($name !== '' && $value !== '' && in_array($name, self::AUTH_REQUEST_HEADERS, true)) {
                return true;
            }
        }

        return false;
    }

    private function isAuthRedirectPath(string $path): bool
    {
        return preg_match('#/(?:login|signin|sign-in|auth)(?:/|$)#i', '/' . ltrim($path, '/')) === 1;
    }

    private function looksLikeHtmlBody(string $body): bool
    {
        $head = ltrim(substr($body, 0, 2048));

        return preg_match('/<!doctype\s+html\b|<html[\s>]/i', $head) === 1;
    }

    /**
     * Fetches a URL using a manual redirect loop so every hop (including hop 0) is strictly validated
     * against authorization policy, cloud metadata SSRF targets, protocol restrictions,
     * DNS-rebinding pinning, and cross-origin credential header stripping.
     *
     * @param array<string, mixed> $options
     * @return array{status: int, initial_status: int, headers: array<string, string>, set_cookies: list<string>, body: string, final_url: string, error: ?string}
     */
    private function fetch(string $url, array $options, Config $config): array
    {
        $headerCheck = $this->validateRequestOptions($options);
        if ($headerCheck !== null) {
            return ['status' => 0, 'initial_status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'final_url' => $url, 'error' => $headerCheck];
        }

        $followRedirects = (bool) ($options['follow_redirects'] ?? true);
        $currentUrl = $url;
        $currentOptions = $options;
        $initialStatus = 0;

        for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
            $parsed = self::parseAndValidateUrl($currentUrl);
            if ($parsed === null) {
                return ['status' => 0, 'initial_status' => $initialStatus, 'headers' => [], 'set_cookies' => [], 'body' => '', 'final_url' => $currentUrl, 'error' => sprintf('Invalid or unsupported URL: %s', $currentUrl)];
            }

            // Always block cloud metadata / link-local targets on hop 0 AND every redirect hop
            if ($this->isCloudMetadataTarget($parsed, false)) {
                return [
                    'status' => 0,
                    'initial_status' => $initialStatus,
                    'headers' => [],
                    'set_cookies' => [],
                    'body' => '',
                    'final_url' => $currentUrl,
                    'error' => sprintf(
                        '%s: target "%s" points to a cloud metadata or link-local address.',
                        $hop > 0 ? 'Redirect blocked' : 'Request blocked',
                        $currentUrl
                    ),
                ];
            }

            // Resolve DNS once, validate every A/AAAA IP against metadata/link-local & authorization policy,
            // and pin the verified IP for both cURL (CURLOPT_RESOLVE) and PHP stream fallback.
            $resolvePin = $this->resolveAndPinHost($parsed, $config, $hop);
            if ($resolvePin['error'] !== null) {
                return ['status' => 0, 'initial_status' => $initialStatus, 'headers' => [], 'set_cookies' => [], 'body' => '', 'final_url' => $currentUrl, 'error' => $resolvePin['error']];
            }

            $response = function_exists('curl_init')
                ? $this->fetchSingleWithCurl($currentUrl, $currentOptions, $resolvePin['entries'])
                : $this->fetchSingleWithStreams($currentUrl, $currentOptions, $parsed, $resolvePin['pinned_ip'], $config);
            if ($hop === 0) {
                $initialStatus = (int) $response['status'];
            }
            $response['final_url'] = $currentUrl;
            $response['initial_status'] = $initialStatus;

            if ($response['error'] !== null || !$followRedirects) {
                return $response;
            }

            $isRedirect = in_array($response['status'], [301, 302, 303, 307, 308], true);
            $location = $response['headers']['location'] ?? null;
            if (!$isRedirect || !is_string($location) || trim($location) === '') {
                return $response;
            }

            if ($hop >= self::MAX_REDIRECTS) {
                return [
                    'status' => $response['status'],
                    'initial_status' => $initialStatus,
                    'headers' => $response['headers'],
                    'set_cookies' => $response['set_cookies'],
                    'body' => '',
                    'final_url' => $currentUrl,
                    'error' => sprintf('Too many redirects (exceeded maximum of %d hops).', self::MAX_REDIRECTS),
                ];
            }

            $nextUrl = $this->resolveUrl(trim($location), $currentUrl);
            if ($nextUrl === null) {
                return [
                    'status' => 0,
                    'initial_status' => $initialStatus,
                    'headers' => [],
                    'set_cookies' => [],
                    'body' => '',
                    'final_url' => $currentUrl,
                    'error' => sprintf('Redirect blocked: invalid or unsupported Location target "%s".', trim($location)),
                ];
            }

            $parsedNext = self::parseAndValidateUrl($nextUrl);
            if ($parsedNext === null) {
                return [
                    'status' => 0,
                    'initial_status' => $initialStatus,
                    'headers' => [],
                    'set_cookies' => [],
                    'body' => '',
                    'final_url' => $currentUrl,
                    'error' => sprintf('Redirect blocked: invalid or unsupported URL "%s".', $nextUrl),
                ];
            }

            // Strip sensitive credentials when crossing origins (scheme, host, or port change)
            if ($this->originOf($parsedNext) !== $this->originOf($parsed)) {
                $currentOptions['headers'] = $this->stripSensitiveHeaders((array) ($currentOptions['headers'] ?? []));
            }

            $currentUrl = $nextUrl;
        }

        return ['status' => 0, 'initial_status' => $initialStatus, 'headers' => [], 'set_cookies' => [], 'body' => '', 'final_url' => $currentUrl, 'error' => 'Redirect loop terminated unexpectedly.'];
    }

    /**
     * @param array<string, mixed> $options
     * @param list<string> $resolveEntries
     * @return array{status: int, headers: array<string, string>, set_cookies: list<string>, body: string, error: ?string}
     */
    private function fetchSingleWithCurl(string $url, array $options, array $resolveEntries = []): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => 'Unable to initialize cURL'];
        }

        $headers = [];
        $setCookies = [];
        $customHeaders = $this->formatCustomHeaderLines((array) ($options['headers'] ?? []));

        $verifyTls = (bool) ($options['verify_tls'] ?? true);
        $timeout = max(1, (int) ($options['timeout'] ?? 10));
        $maxBytes = self::MAX_RESPONSE_BYTES;
        $body = '';
        $truncated = false;

        $curlOptions = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_USERAGENT => (string) ($options['user_agent'] ?? 'SentinelAudit/1.3 (+security-scanner)'),
            CURLOPT_SSL_VERIFYPEER => $verifyTls,
            CURLOPT_SSL_VERIFYHOST => $verifyTls ? 2 : 0,
            CURLOPT_ENCODING => '',
            CURLOPT_HTTPHEADER => $customHeaders,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$headers, &$setCookies): int {
                $len = strlen($headerLine);
                $trimmed = trim($headerLine);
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
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body, &$truncated, $maxBytes): int {
                $chunkLen = strlen($chunk);
                $remaining = $maxBytes - strlen($body);
                if ($remaining <= 0) {
                    $truncated = true;

                    return 0;
                }
                if ($chunkLen > $remaining) {
                    $body .= substr($chunk, 0, $remaining);
                    $truncated = true;

                    return 0;
                }
                $body .= $chunk;

                return $chunkLen;
            },
        ];

        if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
            $curlOptions[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS') && defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
            $curlOptions[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if ($resolveEntries !== [] && defined('CURLOPT_RESOLVE')) {
            $curlOptions[CURLOPT_RESOLVE] = $resolveEntries;
        }
        if (!empty($options['raw_path']) && defined('CURLOPT_PATH_AS_IS')) {
            $curlOptions[CURLOPT_PATH_AS_IS] = true;
        }

        curl_setopt_array($ch, $curlOptions);

        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        if ($ok === false && !($truncated && $errno === CURLE_WRITE_ERROR)) {
            $err = curl_error($ch) ?: 'Unknown cURL error';

            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => $err];
        }

        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        return [
            'status' => $status,
            'headers' => $headers,
            'set_cookies' => $setCookies,
            'body' => $body,
            'error' => null,
        ];
    }

    /**
     * @param array<string, mixed> $options
     * @param array{scheme: string, host: string, raw_host: string, port: ?int, path: string, query: ?string, is_ipv6: bool} $parsed
     * @return array{status: int, headers: array<string, string>, set_cookies: list<string>, body: string, error: ?string}
     */
    private function fetchSingleWithStreams(string $url, array $options, array $parsed, ?string $pinnedIp, Config $config): array
    {
        $host = $parsed['host'];
        $authorized = (bool) ($config->live['authorized'] ?? false);

        if (!$authorized && (str_ends_with($host, '.test') || str_ends_with($host, '.localhost'))) {
            if ($pinnedIp === null || !self::isLoopbackIp($pinnedIp)) {
                return [
                    'status' => 0,
                    'headers' => [],
                    'set_cookies' => [],
                    'body' => '',
                    'error' => sprintf('Request blocked: unpinned stream resolution for "%s" is forbidden without --authorized.', $host),
                ];
            }
        }

        $customHeaders = $this->formatCustomHeaderLines((array) ($options['headers'] ?? []));
        $hasExplicitHostHeader = false;
        foreach ($customHeaders as $hdrLine) {
            if (preg_match('/^host\s*:/i', $hdrLine) === 1) {
                $hasExplicitHostHeader = true;
                break;
            }
        }

        $headerLines = [
            'User-Agent: ' . (string) ($options['user_agent'] ?? 'SentinelAudit/1.3 (+security-scanner)'),
        ];

        $verifyTls = (bool) ($options['verify_tls'] ?? true);
        $sslOptions = [
            'verify_peer' => $verifyTls,
            'verify_peer_name' => $verifyTls,
        ];

        $requestUrl = $url;
        if ($pinnedIp !== null) {
            $ipHost = str_contains($pinnedIp, ':') ? ('[' . $pinnedIp . ']') : $pinnedIp;
            $portPart = $parsed['port'] !== null ? (':' . $parsed['port']) : '';
            $queryPart = $parsed['query'] !== null ? ('?' . $parsed['query']) : '';
            $requestUrl = $parsed['scheme'] . '://' . $ipHost . $portPart . $parsed['path'] . $queryPart;

            if (!$hasExplicitHostHeader) {
                $isDefaultPort = $parsed['port'] === null
                    || ($parsed['scheme'] === 'http' && $parsed['port'] === 80)
                    || ($parsed['scheme'] === 'https' && $parsed['port'] === 443);
                $hostHeaderVal = $isDefaultPort ? $parsed['raw_host'] : ($parsed['raw_host'] . ':' . $parsed['port']);
                $headerLines[] = 'Host: ' . $hostHeaderVal;
            }

            if ($parsed['scheme'] === 'https') {
                $sslOptions['peer_name'] = $host;
                $sslOptions['SNI_enabled'] = true;
            }
        }

        foreach ($customHeaders as $line) {
            $headerLines[] = $line;
        }

        $context = stream_context_create([
            'http' => [
                'method' => 'GET',
                'timeout' => max(1, (int) ($options['timeout'] ?? 10)),
                'ignore_errors' => true,
                'follow_location' => 0,
                'max_redirects' => 0,
                'header' => implode("\r\n", $headerLines),
            ],
            'ssl' => $sslOptions,
        ]);

        // Use fopen() + stream_get_meta_data()['wrapper_data'] so PHP 7.4–8.5+ all return
        // full status/headers/Set-Cookie/Location with zero PHP 8.5 deprecations.
        $fp = @fopen($requestUrl, 'rb', false, $context);
        if ($fp === false) {
            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => 'Failed to fetch URL via stream wrapper'];
        }

        try {
            $meta = stream_get_meta_data($fp);
            $rawHeaders = isset($meta['wrapper_data']) && is_array($meta['wrapper_data']) ? $meta['wrapper_data'] : [];
            $body = stream_get_contents($fp, self::MAX_RESPONSE_BYTES);
        } finally {
            fclose($fp);
        }

        if ($body === false) {
            return ['status' => 0, 'headers' => [], 'set_cookies' => [], 'body' => '', 'error' => 'Failed to read response body via stream wrapper'];
        }

        $status = 0;
        $headers = [];
        $setCookies = [];
        foreach ($rawHeaders as $line) {
            if (!is_string($line)) {
                continue;
            }
            if (preg_match('/^HTTP\/\S+\s+(\d{3})/i', trim($line), $m) === 1) {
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
                    $headers[$name] = isset($headers[$name]) ? $headers[$name] . ', ' . $val : $val;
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
     * Validates custom HTTP headers and User-Agent against CRLF / NUL header injection.
     *
     * @param array<string, mixed> $options
     */
    private function validateRequestOptions(array $options): ?string
    {
        if (isset($options['user_agent'])) {
            $ua = (string) $options['user_agent'];
            if (preg_match('/[\r\n\0]/', $ua) === 1) {
                return 'Invalid live.user_agent value: CR, LF, and NUL bytes are forbidden.';
            }
        }

        foreach ((array) ($options['headers'] ?? []) as $k => $v) {
            $name = '';
            $value = '';
            if (is_string($k)) {
                $name = trim($k);
                $value = (string) $v;
            } else {
                $raw = (string) $v;
                if (preg_match('/[\r\n\0]/', $raw) === 1) {
                    return 'Invalid custom HTTP header: CR, LF, and NUL bytes are forbidden.';
                }
                $parts = explode(':', $raw, 2);
                if (count($parts) !== 2) {
                    return sprintf('Invalid custom HTTP header format "%s": expected "Name: Value".', $raw);
                }
                $name = trim($parts[0]);
                $value = trim($parts[1]);
            }

            if ($name === '' || preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $name) !== 1) {
                return sprintf('Invalid custom HTTP header name "%s".', $name);
            }
            if (preg_match('/[\r\n\0]/', $value) === 1) {
                return sprintf('Invalid value for custom HTTP header "%s": CR, LF, and NUL bytes are forbidden.', $name);
            }
        }

        return null;
    }

    /**
     * @param array<int|string, mixed> $headers
     * @return list<string>
     */
    private function formatCustomHeaderLines(array $headers): array
    {
        $lines = [];
        foreach ($headers as $k => $v) {
            if (is_string($k)) {
                $lines[] = sprintf('%s: %s', trim($k), trim((string) $v));
            } else {
                $lines[] = trim((string) $v);
            }
        }

        return $lines;
    }

    /**
     * Strips sensitive authentication/session headers before following a cross-origin redirect.
     *
     * @param array<int|string, mixed> $headers
     * @return array<int|string, mixed>
     */
    private function stripSensitiveHeaders(array $headers): array
    {
        $filtered = [];
        foreach ($headers as $k => $v) {
            if (is_string($k)) {
                $name = strtolower(trim($k));
                if (in_array($name, self::SENSITIVE_CROSS_ORIGIN_HEADERS, true)) {
                    continue;
                }
                $filtered[$k] = $v;
            } else {
                $raw = (string) $v;
                $colonPos = strpos($raw, ':');
                $name = $colonPos !== false ? strtolower(trim(substr($raw, 0, $colonPos))) : '';
                if (in_array($name, self::SENSITIVE_CROSS_ORIGIN_HEADERS, true)) {
                    continue;
                }
                $filtered[] = $v;
            }
        }

        return $filtered;
    }

    /**
     * Resolves DNS once for a validated hop, verifies EVERY resolved A/AAAA IP against cloud metadata /
     * link-local ranges (and strict loopback for unauthorized *.localhost / *.test), and returns both
     * CURLOPT_RESOLVE pin entries and the pinned IP for stream-wrapper connections (blocking DNS rebinding
     * on both unauthorized local hops AND authorized remote hops/redirects).
     *
     * @param array{scheme: string, host: string, raw_host: string, port: ?int, path: string, query: ?string, is_ipv6: bool} $parsed
     * @return array{entries: list<string>, pinned_ip: ?string, error: ?string}
     */
    private function resolveAndPinHost(array $parsed, Config $config, int $hop): array
    {
        $host = $parsed['host'];
        $prefix = $hop > 0 ? 'Redirect blocked' : 'Request blocked';
        $authorized = (bool) ($config->live['authorized'] ?? false);

        // Literal IPv4 or IPv6 address: validate directly without DNS lookup
        if ($parsed['is_ipv6'] || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (self::isCloudMetadataOrLinkLocalIp($host)) {
                return [
                    'entries' => [],
                    'pinned_ip' => null,
                    'error' => sprintf('%s: target "%s" points to a cloud metadata or link-local address.', $prefix, $host),
                ];
            }
            if (!$authorized && !self::isLoopbackIp($host)) {
                return [
                    'entries' => [],
                    'pinned_ip' => null,
                    'error' => sprintf('%s: target "%s" leaves local loopback and requires --authorized.', $prefix, $host),
                ];
            }

            return ['entries' => [], 'pinned_ip' => null, 'error' => null];
        }

        $isLoopbackDomain = $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.test');

        if (!$authorized && !$isLoopbackDomain) {
            return [
                'entries' => [],
                'pinned_ip' => null,
                'error' => sprintf('%s: target "%s" leaves local loopback and requires --authorized.', $prefix, $host),
            ];
        }

        $rawIps = $this->dnsResolver !== null
            ? (array) ($this->dnsResolver)($host)
            : self::resolveAllIps($host);

        $verifiedIps = [];
        foreach ($rawIps as $rawIp) {
            if (!is_string($rawIp)) {
                continue;
            }
            $cleanIp = trim($rawIp, " \t[]");
            if ($cleanIp === '' || filter_var($cleanIp, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            if (self::isCloudMetadataOrLinkLocalIp($cleanIp)) {
                return [
                    'entries' => [],
                    'pinned_ip' => null,
                    'error' => sprintf('%s: target "%s" resolves to a cloud metadata or link-local address (%s).', $prefix, $host, $cleanIp),
                ];
            }
            $verifiedIps[] = $cleanIp;
        }
        $verifiedIps = array_values(array_unique($verifiedIps));

        if ($verifiedIps === []) {
            if ($host === 'localhost' && $this->dnsResolver === null) {
                return ['entries' => [], 'pinned_ip' => null, 'error' => null];
            }
            if (!$authorized && (str_ends_with($host, '.localhost') || str_ends_with($host, '.test'))) {
                return [
                    'entries' => [],
                    'pinned_ip' => null,
                    'error' => sprintf('Target "%s" did not resolve exclusively to loopback addresses and requires --authorized.', $host),
                ];
            }

            return [
                'entries' => [],
                'pinned_ip' => null,
                'error' => sprintf('%s: unable to resolve DNS records for host "%s".', $prefix, $host),
            ];
        }

        if (!$authorized && ($isLoopbackDomain && ($host !== 'localhost' || $this->dnsResolver !== null))) {
            foreach ($verifiedIps as $ip) {
                if (!self::isLoopbackIp($ip)) {
                    return [
                        'entries' => [],
                        'pinned_ip' => null,
                        'error' => sprintf('Target "%s" did not resolve exclusively to loopback addresses and requires --authorized.', $host),
                    ];
                }
            }
        }

        // Prefer IPv4 when available for broadest compatibility
        $pinnedIp = $verifiedIps[0];
        foreach ($verifiedIps as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $pinnedIp = $ip;
                break;
            }
        }

        $port = $parsed['port'] ?? ($parsed['scheme'] === 'https' ? 443 : 80);
        $formattedIp = str_contains($pinnedIp, ':') ? ('[' . $pinnedIp . ']') : $pinnedIp;

        return [
            'entries' => [sprintf('%s:%d:%s', $host, $port, $formattedIp)],
            'pinned_ip' => $pinnedIp,
            'error' => null,
        ];
    }

    private static function isLoopbackIp(string $ip): bool
    {
        $clean = trim($ip, '[]');
        if ($clean === '') {
            return false;
        }

        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return str_starts_with($clean, '127.');
        }

        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = @inet_pton($clean);
            $loopbackV6 = @inet_pton('::1');

            return $packed !== false && $loopbackV6 !== false && $packed === $loopbackV6;
        }

        return false;
    }

    /**
     * Resolves A/AAAA records for $host and returns the IP list ONLY when non-empty and
     * EVERY resolved record is a strict loopback address (127.0.0.0/8 or ::1).
     *
     * @return list<string>
     */
    private static function resolveVerifiedLoopbackIps(string $host, ?callable $dnsResolver = null): array
    {
        $ips = $dnsResolver !== null ? (array) $dnsResolver($host) : self::resolveAllIps($host);
        if ($ips === []) {
            return [];
        }

        $verified = [];
        foreach ($ips as $ip) {
            if (!is_string($ip) || !self::isLoopbackIp($ip)) {
                return [];
            }
            $verified[] = trim($ip, '[]');
        }

        return array_values(array_unique($verified));
    }

    /**
     * @return list<string>
     */
    private static function resolveAllIps(string $host): array
    {
        $ips = [];
        if (function_exists('dns_get_record')) {
            $aRecords = @dns_get_record($host, DNS_A);
            if (is_array($aRecords)) {
                foreach ($aRecords as $rec) {
                    if (isset($rec['ip']) && is_string($rec['ip']) && $rec['ip'] !== '') {
                        $ips[] = $rec['ip'];
                    }
                }
            }
            $aaaaRecords = @dns_get_record($host, DNS_AAAA);
            if (is_array($aaaaRecords)) {
                foreach ($aaaaRecords as $rec) {
                    if (isset($rec['ipv6']) && is_string($rec['ipv6']) && $rec['ipv6'] !== '') {
                        $ips[] = $rec['ipv6'];
                    }
                }
            }
        }

        $osIps = @gethostbynamel($host);
        if (is_array($osIps)) {
            foreach ($osIps as $ip) {
                if (is_string($ip) && $ip !== '') {
                    $ips[] = $ip;
                }
            }
        }

        return array_values(array_unique($ips));
    }

    /**
     * @param array{scheme: string, host: string, raw_host: string, port: ?int, path: string, query: ?string, is_ipv6: bool} $parsed
     */
    private function isCloudMetadataTarget(array $parsed, bool $resolveHostname): bool
    {
        $host = strtolower($parsed['host']);
        if (in_array($host, self::CLOUD_METADATA_HOSTS, true) || str_ends_with($host, '.metadata.google.internal')) {
            return true;
        }

        if (self::isCloudMetadataOrLinkLocalIp($host)) {
            return true;
        }

        if (
            $resolveHostname
            && !$parsed['is_ipv6']
            && filter_var($host, FILTER_VALIDATE_IP) === false
            && $host !== 'localhost'
        ) {
            $resolved = $this->dnsResolver !== null ? (array) ($this->dnsResolver)($host) : self::resolveAllIps($host);
            foreach ($resolved as $ip) {
                if (is_string($ip) && self::isCloudMetadataOrLinkLocalIp($ip)) {
                    return true;
                }
            }
        }

        return false;
    }

    public static function isCloudMetadataOrLinkLocalIp(string $ip): bool
    {
        $clean = strtolower(trim($ip, '[]'));
        if ($clean === '') {
            return false;
        }

        if (in_array($clean, self::CLOUD_METADATA_HOSTS, true)) {
            return true;
        }

        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return str_starts_with($clean, '169.254.') || $clean === '100.100.100.200';
        }

        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = @inet_pton($clean);
            if ($packed === false || strlen($packed) !== 16) {
                return false;
            }

            // AWS IPv6 IMDS fd00:ec2::254
            $awsImds = @inet_pton('fd00:ec2::254');
            if ($awsImds !== false && $packed === $awsImds) {
                return true;
            }

            // IPv6 link-local fe80::/10
            $firstByte = ord($packed[0]);
            $secondByte = ord($packed[1]);
            if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) {
                return true;
            }

            // Unwrap IPv6 embedded-IPv4 prefixes:
            // - IPv4-mapped ::ffff:0:0/96          (\x00 x10 + \xff\xff)
            // - IPv4-translated ::ffff:0:0:0/96    (\x00 x8  + \xff\xff\x00\x00)
            // - NAT64 well-known 64:ff9b::/96      (\x00\x64\xff\x9b + \x00 x8)
            // - IPv4-compatible ::/96              (\x00 x12 + non-zero last 4 bytes excluding :: and ::1)
            $prefix12 = substr($packed, 0, 12);
            $tail4 = substr($packed, 12, 4);
            $isEmbeddedV4 = $prefix12 === (str_repeat("\0", 10) . "\xff\xff")
                || $prefix12 === (str_repeat("\0", 8) . "\xff\xff\x00\x00")
                || $prefix12 === ("\x00\x64\xff\x9b" . str_repeat("\0", 8))
                || ($prefix12 === str_repeat("\0", 12) && $tail4 !== "\x00\x00\x00\x00" && $tail4 !== "\x00\x00\x00\x01");

            if ($isEmbeddedV4) {
                $mappedV4 = sprintf(
                    '%d.%d.%d.%d',
                    ord($packed[12]),
                    ord($packed[13]),
                    ord($packed[14]),
                    ord($packed[15])
                );

                return self::isCloudMetadataOrLinkLocalIp($mappedV4);
            }
        }

        return false;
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

    /**
     * Collects up to MAX_STATIC_ALIAS_PREFIXES unique same-origin top-level static asset directory prefixes
     * (e.g. `static`, `assets`, `media`) in HTML document order for Nginx off-by-slash `alias` checks.
     *
     * @param array<string, string> $prefixes
     */
    private function collectStaticAssetPrefixes(string $html, string $baseUrl, string $origin, array &$prefixes): void
    {
        /** @var list<array{offset: int, ref: string}> $refs */
        $refs = [];

        if (preg_match_all('/<(?:script|img|source)\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $html, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $ref = trim((isset($match[1][0]) && $match[1][0] !== '') ? $match[1][0] : ($match[2][0] ?? ''));
                if ($ref !== '') {
                    $refs[] = ['offset' => (int) $match[0][1], 'ref' => $ref];
                }
            }
        }

        if (preg_match_all('/<link\b([^>]*)>/i', $html, $linkMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($linkMatches as $linkMatch) {
                $attrs = $linkMatch[1][0];
                if (preg_match('/\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $attrs, $hm) !== 1) {
                    continue;
                }
                $href = trim((isset($hm[1]) && $hm[1] !== '') ? $hm[1] : ($hm[2] ?? ''));
                if ($href === '') {
                    continue;
                }
                $isAssetRel = preg_match('/\brel\s*=\s*(?:"[^"]*(?:stylesheet|icon|preload|modulepreload|manifest)[^"]*"|\'[^\']*(?:stylesheet|icon|preload|modulepreload|manifest)[^\']*\')/i', $attrs) === 1;
                if ($isAssetRel || $this->isStaticAssetPath($href)) {
                    $refs[] = ['offset' => (int) $linkMatch[0][1], 'ref' => $href];
                }
            }
        }

        if (preg_match_all('/<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $html, $aMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($aMatches as $match) {
                $href = trim((isset($match[1][0]) && $match[1][0] !== '') ? $match[1][0] : ($match[2][0] ?? ''));
                if ($href !== '' && $this->isStaticAssetPath($href)) {
                    $refs[] = ['offset' => (int) $match[0][1], 'ref' => $href];
                }
            }
        }

        usort($refs, static function (array $a, array $b): int {
            return $a['offset'] <=> $b['offset'];
        });

        foreach ($refs as $item) {
            if (count($prefixes) >= self::MAX_STATIC_ALIAS_PREFIXES) {
                break;
            }
            $resolved = $this->resolveUrl($item['ref'], $baseUrl);
            if ($resolved === null) {
                continue;
            }
            $parsed = self::parseAndValidateUrl($resolved);
            if ($parsed === null || $this->originOf($parsed) !== $origin) {
                continue;
            }
            $segments = explode('/', ltrim($parsed['path'], '/'));
            if (count($segments) < 2) {
                continue;
            }
            $prefix = $segments[0];
            if (preg_match('/^[A-Za-z0-9_-]{1,64}$/', $prefix) !== 1) {
                continue;
            }
            $lowerPrefix = strtolower($prefix);
            if (!isset($prefixes[$lowerPrefix])) {
                $prefixes[$lowerPrefix] = $prefix;
            }
        }
    }

    private function isStaticAssetPath(string $ref): bool
    {
        $path = strtolower((string) parse_url($ref, PHP_URL_PATH));

        return preg_match('/\.(?:js|mjs|css|map|png|jpe?g|gif|webp|svg|ico|pdf|woff2?|ttf|eot|mp4|mp3)$/', $path) === 1;
    }

    private function resolveUrl(string $ref, string $baseUrl): ?string
    {
        if (
            $ref === ''
            || str_starts_with($ref, '#')
            || preg_match('/[\\\\\x00-\x20\x7F]/', $ref) === 1
        ) {
            return null;
        }

        // Reject any explicit non-http(s) scheme (mailto:, javascript:, data:, file:, gopher:, etc.)
        if (preg_match('/^([a-z][a-z0-9+.\-]*):/i', $ref, $schemeMatch) === 1) {
            $refScheme = strtolower($schemeMatch[1]);
            if (!in_array($refScheme, ['http', 'https'], true)) {
                return null;
            }

            return self::parseAndValidateUrl($ref) !== null ? $ref : null;
        }

        $base = self::parseAndValidateUrl($baseUrl);
        if ($base === null) {
            return null;
        }

        $origin = $this->originOf($base);
        if ($origin === '') {
            return null;
        }

        if (str_starts_with($ref, '//')) {
            $candidate = $base['scheme'] . ':' . $ref;

            return self::parseAndValidateUrl($candidate) !== null ? $candidate : null;
        }

        if (str_starts_with($ref, '/')) {
            $candidate = $origin . $ref;

            return self::parseAndValidateUrl($candidate) !== null ? $candidate : null;
        }

        $basePath = $base['path'];
        if (str_starts_with($ref, '?')) {
            $candidate = $origin . $basePath . $ref;

            return self::parseAndValidateUrl($candidate) !== null ? $candidate : null;
        }

        // Pure URL slash-based parent directory calculation (avoids Windows dirname() backslash bug)
        if (str_ends_with($basePath, '/')) {
            $dir = $basePath;
        } else {
            $slashPos = strrpos($basePath, '/');
            $dir = $slashPos === false ? '/' : substr($basePath, 0, $slashPos + 1);
        }

        $combined = $this->normalizeRelativePath($dir . $ref);
        $candidate = $origin . $combined;

        return self::parseAndValidateUrl($candidate) !== null ? $candidate : null;
    }

    private function normalizeRelativePath(string $pathWithQuery): string
    {
        $suffix = '';
        $qPos = strpos($pathWithQuery, '?');
        $hPos = strpos($pathWithQuery, '#');
        $cut = false;
        if ($qPos !== false && $hPos !== false) {
            $cut = min($qPos, $hPos);
        } elseif ($qPos !== false) {
            $cut = $qPos;
        } elseif ($hPos !== false) {
            $cut = $hPos;
        }

        if ($cut !== false) {
            $suffix = substr($pathWithQuery, $cut);
            $path = substr($pathWithQuery, 0, $cut);
        } else {
            $path = $pathWithQuery;
        }

        $trailingSlash = str_ends_with($path, '/');
        $segments = explode('/', $path);
        $stack = [];
        foreach ($segments as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($stack);
            } else {
                $stack[] = $seg;
            }
        }

        $result = '/' . implode('/', $stack);
        if ($trailingSlash && $result !== '/') {
            $result .= '/';
        }

        return $result . $suffix;
    }

    /**
     * @param array<string, mixed> $parsed
     */
    private function originOf(array $parsed): string
    {
        if (isset($parsed['user']) || isset($parsed['pass'])) {
            return '';
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return '';
        }

        $host = strtolower((string) ($parsed['raw_host'] ?? ($parsed['host'] ?? '')));
        if ($host === '' || preg_match('/[\\\\\x00-\x20\x7F@]/', $host) === 1) {
            return '';
        }

        $port = isset($parsed['port']) ? (int) $parsed['port'] : null;
        if (
            $port !== null
            && (($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443))
        ) {
            $port = null;
        }

        $portSuffix = $port !== null ? (':' . $port) : '';

        return $scheme . '://' . $host . $portSuffix;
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
