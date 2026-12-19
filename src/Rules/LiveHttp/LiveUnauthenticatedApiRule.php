<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\LiveHttp;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class LiveUnauthenticatedApiRule extends AbstractRule
{
    private const REDACTED_KEY_LABEL = '[redacted-key]';

    /**
     * Auth and documentation segments that are always skipped regardless of payload field names
     * (e.g. login forms or OpenAPI schemas legitimately mention "email"/"password"/"token").
     *
     * @var list<string>
     */
    private const HARD_PUBLIC_SEGMENTS = [
        'login',
        'signin',
        'sign-in',
        'register',
        'signup',
        'sign-up',
        'logout',
        'forgot',
        'forgot-password',
        'reset-password',
        'csrf',
        'csrf-cookie',
        'docs',
        'swagger',
        'openapi',
        'api-docs',
        'redoc',
    ];

    /**
     * Intentionally public non-auth endpoints (skipped unless payload leaks strict PII/secrets).
     * Note: generic segments 'info', 'status', and 'search' are scoped separately so sensitive
     * entity paths like /api/users/info, /api/orders/status, and /api/users/search are never suppressed.
     *
     * @var list<string>
     */
    private const PUBLIC_SEGMENTS = [
        'health',
        'healthz',
        'health-check',
        'healthcheck',
        'health_check',
        'health-checks',
        'health_checks',
        'liveness',
        'readiness',
        'ready',
        'readyz',
        'live',
        'livez',
        'ping',
        'up',
        'version',
        'public',
        'catalog',
        'products',
        'categories',
        'posts',
        'articles',
        'blogs',
        'news',
        'tags',
        'sitemap',
        'robots',
        'locale',
        'locales',
        'translations',
        'currencies',
        'countries',
        'languages',
        'faqs',
        'announcements',
        'banners',
    ];

    /**
     * Segments that are only considered public when they are the sole/root API segment
     * (e.g. /api/status, /api/v1/status, /api/info, /api/v1/info).
     *
     * @var list<string>
     */
    private const ROOT_ONLY_PUBLIC_SEGMENTS = [
        'status',
        'info',
    ];

    /**
     * Sensitive entity path segments that prevent a trailing 'search' segment from
     * treating the endpoint as public.
     *
     * @var list<string>
     */
    private const SENSITIVE_PATH_SEGMENTS = [
        'user',
        'users',
        'customer',
        'customers',
        'order',
        'orders',
        'invoice',
        'invoices',
        'account',
        'accounts',
        'employee',
        'employees',
        'patient',
        'patients',
        'payment',
        'payments',
        'admin',
        'admins',
        'audit',
        'audit-logs',
        'audit_logs',
        'log',
        'logs',
        'token',
        'tokens',
        'secret',
        'secrets',
        'member',
        'members',
        'client',
        'clients',
        'transaction',
        'transactions',
        'profile',
        'profiles',
        'session',
        'sessions',
        'credential',
        'credentials',
        'payroll',
        'salary',
        'salaries',
        'billing',
        'private',
        'internal',
    ];

    /**
     * Benign discovery/HATEOAS metadata keys allowed on root API endpoints
     * (/api, /api/v1, /api/v2, /v1, /v2).
     *
     * @var list<string>
     */
    private const ROOT_API_META_KEYS = [
        'name',
        'app',
        'service',
        'title',
        'description',
        'version',
        'api_version',
        'env',
        'environment',
        'status',
        'ok',
        'success',
        'healthy',
        'health',
        'alive',
        'ready',
        'uptime',
        'timestamp',
        'time',
        'docs',
        'docs_url',
        'documentation',
        'openapi',
        'swagger',
        'links',
        '_links',
        'endpoints',
        'message',
        'msg',
        'detail',
        'details',
        'meta',
        'build',
        'commit',
        'revision',
        'region',
        'hostname',
        'ping',
        'pong',
    ];

    /** @var list<string> */
    private const META_ONLY_KEYS = [
        'status',
        'ok',
        'success',
        'message',
        'msg',
        'detail',
        'details',
        'error',
        'errors',
        'exception',
        'fault',
        'code',
        'status_code',
        'statuscode',
        'error_code',
        'error_message',
        'version',
        'api_version',
        'service',
        'app',
        'env',
        'environment',
        'timestamp',
        'time',
        'uptime',
        'healthy',
        'health',
        'alive',
        'ready',
        'ping',
        'pong',
        'meta',
        'links',
        'pagination',
        'page',
        'per_page',
        'current_page',
        'last_page',
        'total',
        'count',
        'trace_id',
        'request_id',
        'build',
        'commit',
        'revision',
        'region',
        'hostname',
        'authenticated',
        'authorized',
        'logged_in',
        'csrf',
        'csrf_token',
        'docs',
    ];

    /** @var list<string> */
    private const COLLECTION_WRAPPER_KEYS = [
        'data',
        'items',
        'results',
        'records',
        'entries',
        'rows',
        'list',
        'users',
        'orders',
        'customers',
        'invoices',
        'accounts',
        'payments',
        'transactions',
        'reports',
        'inventory',
        'members',
        'clients',
        'employees',
        'tickets',
        'sessions',
        'audit_logs',
        'logs',
        'contacts',
        'profiles',
        'patients',
        'leads',
        'projects',
        'tenants',
    ];

    /**
     * Singular object/config wrapper keys that commonly encapsulate an entity or secrets payload.
     *
     * @var list<string>
     */
    private const SINGULAR_WRAPPER_KEYS = [
        'user',
        'account',
        'profile',
        'member',
        'customer',
        'employee',
        'admin',
        'order',
        'invoice',
        'payment',
        'transaction',
        'subscription',
        'config',
        'settings',
        'configuration',
        'session',
        'token',
        'credentials',
        'secret',
        'secrets',
        'report',
        'record',
        'item',
        'result',
        'payload',
        'response',
        'me',
        'current_user',
    ];

    /**
     * High-risk credential/secret field names that flag even as a single top-level scalar key.
     *
     * @var list<string>
     */
    private const HIGH_RISK_CREDENTIAL_KEYS = [
        'access_token',
        'refresh_token',
        'id_token',
        'api_key',
        'apikey',
        'secret',
        'secret_key',
        'private_key',
        'jwt',
        'password',
        'password_hash',
        'client_secret',
        'session_token',
        'auth_token',
    ];

    /**
     * Diagnostic / validation-error field names that do not constitute real entity records
     * when nested inside an error envelope's data array.
     *
     * @var list<string>
     */
    private const DIAGNOSTIC_ERROR_KEYS = [
        'reason',
        'redirect',
        'redirect_url',
        'login_url',
        'auth_url',
        'field',
        'param',
        'parameter',
        'path',
        'pointer',
        'source',
        'rule',
        'constraint',
        'expected',
        'received',
        'location',
        'hint',
        'help',
        'docs_url',
        'title',
        'type',
        'instance',
    ];

    /** @var list<string> */
    private const SENSITIVE_FIELD_NAMES = [
        'email',
        'emails',
        'email_address',
        'password',
        'password_hash',
        'passwd',
        'token',
        'tokens',
        'access_token',
        'refresh_token',
        'id_token',
        'session_token',
        'auth_token',
        'jwt',
        'api_key',
        'apikey',
        'secret',
        'secrets',
        'secret_key',
        'client_secret',
        'credentials',
        'ssn',
        'social_security',
        'phone',
        'phone_number',
        'mobile',
        'address',
        'street_address',
        'home_address',
        'role',
        'roles',
        'is_admin',
        'admin',
        'permissions',
        'salary',
        'wage',
        'compensation',
        'card',
        'card_number',
        'credit_card',
        'iban',
        'bank_account',
        'routing_number',
        'users',
        'customers',
        'orders',
        'invoices',
        'payments',
        'audit_logs',
        'private',
        'private_key',
        'bearer',
        'session_id',
        'remember_token',
        'two_factor_secret',
        'recovery_codes',
    ];

    /** @var list<string> */
    private const ERROR_STATUS_VALUES = [
        'error',
        'fail',
        'failed',
        'unauthorized',
        'unauthenticated',
        'forbidden',
        'denied',
        'not_found',
    ];

    /** @var list<string> */
    private const IGNORED_XML_ROOTS = [
        'html',
        'svg',
        'rss',
        'feed',
        'urlset',
        'sitemapindex',
        'error',
        'errors',
        'fault',
        'health',
        'status',
    ];

    public function id(): string
    {
        return 'LIVE_UNAUTHENTICATED_API_EXPOSURE';
    }

    public function title(): string
    {
        return 'Unauthenticated API endpoint returns live structured data without credentials';
    }

    public function description(): string
    {
        return 'Detects live API endpoints that return structured JSON or XML record payloads without authentication credentials, while filtering out intentionally public endpoints, empty bodies, and error/status envelopes.';
    }

    public function category(): Category
    {
        return Category::liveHttp();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-306';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->isLive()
            && in_array((string) ($target->metadata['probe_kind'] ?? ''), ['page', 'route_probe', 'api_discovery'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $status = (int) ($target->metadata['status'] ?? 0);
        if ($status < 200 || $status >= 300 || $status === 204) {
            return [];
        }

        if (($target->metadata['request_had_auth'] ?? false) === true) {
            return [];
        }

        $url = $this->resolveTargetUrl($target);
        $displayPath = $this->extractPath($url);
        $normPath = strtolower($displayPath);

        if ($this->isHardExcludedPublicPath($normPath, $context)) {
            return [];
        }

        $isSoftPublicPath = $this->isSoftPublicEndpointPath($normPath);

        $headers = is_array($target->metadata['headers'] ?? null) ? $target->metadata['headers'] : [];
        $rawContentType = (string) ($target->metadata['content_type'] ?? $headers['content-type'] ?? '');
        $mimeType = $this->extractMimeType($rawContentType);

        if ($this->isDisallowedContentType($mimeType)) {
            return [];
        }

        $body = trim($target->content);
        if ($body === '' || $this->looksLikeHtml($body)) {
            return [];
        }

        $isRepoApiRoute = $this->isRepoApiRoute($target);
        $isApiPath = $this->looksLikeApiPath($normPath, $target);
        if (!$isApiPath && !$isRepoApiRoute) {
            return [];
        }

        $isRootApiPath = $this->isRootApiPath($normPath);
        $analysis = $this->analyzeStructuredPayload($body, $mimeType, $isRootApiPath);
        if ($analysis === null) {
            return [];
        }

        // For non-/api/ routes discovered from routes/api.php, require JSON payload explicitly
        if (!$isApiPath && $isRepoApiRoute && $analysis['format'] !== 'json') {
            return [];
        }

        // Soft-public non-auth paths (e.g. /api/health, /api/status, /api/search, /api/products)
        // are skipped unless the response body itself contains strict PII or credential fields.
        if ($isSoftPublicPath && !$analysis['has_strict_pii_or_secret']) {
            return [];
        }

        $summaryKeys = $analysis['summary_keys'];
        $sensitiveKeys = $this->findSensitiveKeys($analysis['all_keys']);
        $hasRedactedSensitiveKey = $analysis['has_redacted_sensitive_key'];
        $rootRequiredAuth = ($target->metadata['root_required_auth'] ?? false) === true;

        $severity = ($sensitiveKeys !== [] || $hasRedactedSensitiveKey || $rootRequiredAuth)
            ? Severity::critical()
            : Severity::high();

        $displayMime = $analysis['display_mime'];
        $keySummary = $summaryKeys !== [] ? implode(', ', array_slice($summaryKeys, 0, 8)) : 'structured_data';
        $snippet = sprintf(
            'GET %s -> HTTP %d (%s, %d bytes; keys: %s)',
            $displayPath,
            $status,
            $displayMime,
            strlen($target->content),
            $keySummary
        );

        $reasonParts = [];
        if ($rootRequiredAuth) {
            $reasonParts[] = 'the application root required authentication, indicating a bypassed or missing auth guard on this API route';
        }
        if ($sensitiveKeys !== []) {
            $reasonParts[] = sprintf(
                'response includes sensitive/privileged fields (%s)',
                implode(', ', array_slice($sensitiveKeys, 0, 6))
            );
        }
        if ($hasRedactedSensitiveKey) {
            $reasonParts[] = 'response object keys contain redacted PII or credential values';
        }

        $description = sprintf(
            'Unauthenticated request to %s returned HTTP %d with live structured %s data (%d bytes; fields: %s)%s.',
            $displayPath,
            $status,
            strtoupper($analysis['format']),
            strlen($target->content),
            $keySummary,
            $reasonParts !== [] ? ' — ' . implode('; ', $reasonParts) : ''
        );

        $remediation = 'Protect this API endpoint with authentication and authorization middleware (e.g. auth:sanctum / auth:api + Policy/Gate checks), return HTTP 401/403 for unauthenticated callers, and restrict public endpoints strictly to intentionally public non-sensitive data.';

        return [$this->finding(
            $target,
            $description,
            $remediation,
            null,
            $snippet,
            $severity,
            null,
            [
                'endpoint' => $displayPath,
                'status' => $status,
                'content_type' => $displayMime,
                'response_bytes' => strlen($target->content),
                'keys' => array_slice($summaryKeys, 0, 12),
                'sensitive_keys' => array_slice($sensitiveKeys, 0, 12),
                'root_required_auth' => $rootRequiredAuth,
            ]
        )];
    }

    private function resolveTargetUrl(ScanTarget $target): string
    {
        foreach (['final_url', 'url'] as $key) {
            if (isset($target->metadata[$key]) && is_string($target->metadata[$key]) && trim($target->metadata[$key]) !== '') {
                return trim($target->metadata[$key]);
            }
        }

        return $target->identifier;
    }

    private function extractPath(string $url): string
    {
        $parsed = parse_url($url, PHP_URL_PATH);
        $path = is_string($parsed) && $parsed !== '' ? $parsed : '/';
        $path = preg_replace('#/+#', '/', $path) ?? $path;
        if (!str_starts_with($path, '/')) {
            $path = '/' . $path;
        }
        if ($path !== '/') {
            $path = rtrim($path, '/');
        }

        return $path === '' ? '/' : $path;
    }

    private function looksLikeApiPath(string $normPath, ScanTarget $target): bool
    {
        if (
            $normPath === '/api'
            || str_starts_with($normPath, '/api/')
            || preg_match('#^/v[123](?:/|$)#', $normPath) === 1
            || $normPath === '/graphql'
            || str_ends_with($normPath, '/graphql')
        ) {
            return true;
        }

        if (($target->metadata['discovered_from'] ?? '') === 'repo_routes') {
            if (str_contains($normPath, '/api/') || str_ends_with($normPath, '/api')) {
                return true;
            }
        }

        return false;
    }

    private function isRepoApiRoute(ScanTarget $target): bool
    {
        $discoveredFrom = strtolower(str_replace('\\', '/', (string) ($target->metadata['discovered_from'] ?? '')));
        if ($discoveredFrom === 'routes/api.php') {
            return true;
        }
        if (!in_array($discoveredFrom, ['repo_routes', 'openapi', 'laravel_runtime'], true)) {
            return false;
        }

        $routeSource = strtolower(str_replace('\\', '/', (string) (
            $target->metadata['route_source']
            ?? $target->metadata['route_file']
            ?? $target->metadata['source_file']
            ?? ''
        )));
        $routeGroup = strtolower((string) ($target->metadata['route_group'] ?? ''));

        return str_ends_with($routeSource, 'routes/api.php')
            || $routeSource === 'api.php'
            || $routeGroup === 'api';
    }

    private function isRootApiPath(string $normPath): bool
    {
        return $normPath === '/api'
            || preg_match('#^/(?:api/)?v\d+(?:\.\d+)?$#', $normPath) === 1;
    }

    /**
     * @return list<string>
     */
    private function splitPathSegments(string $normPath): array
    {
        return array_values(array_filter(explode('/', $normPath), static function (string $s): bool {
            return $s !== '';
        }));
    }

    private function stripKnownSegmentExtension(string $segment): string
    {
        return preg_replace('/\.(?:json|xml|yaml|yml|txt|html)$/', '', $segment) ?? $segment;
    }

    private function isHardExcludedPublicPath(string $normPath, ScanContext $context): bool
    {
        $segments = $this->splitPathSegments($normPath);
        $hardLookup = array_fill_keys(self::HARD_PUBLIC_SEGMENTS, true);

        $extraPublic = $this->option($context, 'public_segments', []);
        if (is_array($extraPublic)) {
            foreach ($extraPublic as $seg) {
                $clean = strtolower(trim((string) $seg, '/ '));
                if ($clean !== '') {
                    $hardLookup[$clean] = true;
                }
            }
        }

        foreach ($segments as $seg) {
            if (isset($hardLookup[$seg])) {
                return true;
            }
            $withoutExt = $this->stripKnownSegmentExtension($seg);
            if ($withoutExt !== $seg && isset($hardLookup[$withoutExt])) {
                return true;
            }
        }

        return false;
    }

    private function isSoftPublicEndpointPath(string $normPath): bool
    {
        $segments = $this->splitPathSegments($normPath);
        if ($segments === []) {
            return false;
        }

        $publicLookup = array_fill_keys(self::PUBLIC_SEGMENTS, true);
        $sensitivePathLookup = array_fill_keys(self::SENSITIVE_PATH_SEGMENTS, true);
        $hasSensitiveSegment = false;

        foreach ($segments as $seg) {
            $withoutExt = $this->stripKnownSegmentExtension($seg);
            if (isset($sensitivePathLookup[$seg]) || ($withoutExt !== $seg && isset($sensitivePathLookup[$withoutExt]))) {
                $hasSensitiveSegment = true;
                break;
            }
        }

        foreach ($segments as $seg) {
            $withoutExt = $this->stripKnownSegmentExtension($seg);
            if (isset($publicLookup[$seg]) || ($withoutExt !== $seg && isset($publicLookup[$withoutExt]))) {
                return true;
            }

            if (($seg === 'search' || $withoutExt === 'search') && !$hasSensitiveSegment) {
                return true;
            }
        }

        // 'status' and 'info' are only treated as public when they are the sole/root API segment
        // (e.g. /api/status, /api/v1/status, /api/info, /api/v1/info), NOT /api/users/info or /api/orders/status.
        $subSegments = $segments;
        if ($subSegments !== [] && $subSegments[0] === 'api') {
            array_shift($subSegments);
        }
        if ($subSegments !== [] && preg_match('/^v\d+(?:\.\d+)?$/', $subSegments[0]) === 1) {
            array_shift($subSegments);
        }

        if (count($subSegments) === 1) {
            $sole = $this->stripKnownSegmentExtension($subSegments[0]);
            if (in_array($sole, self::ROOT_ONLY_PUBLIC_SEGMENTS, true)) {
                return true;
            }
        }

        return false;
    }

    private function extractMimeType(string $rawContentType): string
    {
        $semi = strpos($rawContentType, ';');
        $mime = $semi !== false ? substr($rawContentType, 0, $semi) : $rawContentType;

        return strtolower(trim($mime));
    }

    private function isDisallowedContentType(string $mimeType): bool
    {
        if ($mimeType === '') {
            return false;
        }

        if (
            str_contains($mimeType, 'html')
            || str_contains($mimeType, 'javascript')
            || str_contains($mimeType, 'ecmascript')
            || str_contains($mimeType, 'css')
            || str_starts_with($mimeType, 'image/')
            || str_starts_with($mimeType, 'font/')
            || str_starts_with($mimeType, 'audio/')
            || str_starts_with($mimeType, 'video/')
            || $mimeType === 'application/octet-stream'
            || $mimeType === 'application/pdf'
            || $mimeType === 'application/rss+xml'
            || $mimeType === 'application/atom+xml'
        ) {
            return true;
        }

        return false;
    }

    private function looksLikeHtml(string $body): bool
    {
        $head = ltrim(substr($body, 0, 2048));

        return preg_match('/^(?:<!doctype\s+html\b|<html[\s>]|<head[\s>]|<body[\s>]|<div[\s>]|<script[\s>])/i', $head) === 1;
    }

    /**
     * @return array{
     *     format: string,
     *     display_mime: string,
     *     summary_keys: list<string>,
     *     all_keys: list<string>,
     *     has_redacted_sensitive_key: bool,
     *     has_strict_pii_or_secret: bool
     * }|null
     */
    private function analyzeStructuredPayload(string $body, string $mimeType, bool $isRootApiPath): ?array
    {
        $isJsonMime = $mimeType === 'application/json'
            || $mimeType === 'text/json'
            || str_ends_with($mimeType, '+json');
        $isXmlMime = $mimeType === 'application/xml'
            || $mimeType === 'text/xml'
            || str_ends_with($mimeType, '+xml');

        if ($isJsonMime || str_starts_with($body, '{') || str_starts_with($body, '[')) {
            $decoded = json_decode($body, true);
            if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
                $jsonAnalysis = $this->analyzeJsonData($decoded, $isRootApiPath);
                if ($jsonAnalysis === null) {
                    return null;
                }

                return [
                    'format' => 'json',
                    'display_mime' => $isJsonMime ? $mimeType : 'application/json',
                    'summary_keys' => $jsonAnalysis['summary_keys'],
                    'all_keys' => $jsonAnalysis['all_keys'],
                    'has_redacted_sensitive_key' => $jsonAnalysis['has_redacted_sensitive_key'],
                    'has_strict_pii_or_secret' => $jsonAnalysis['has_strict_pii_or_secret'],
                ];
            }

            if ($isJsonMime) {
                return null;
            }
        }

        if ($isXmlMime && str_starts_with($body, '<')) {
            $xmlAnalysis = $this->analyzeXmlData($body);
            if ($xmlAnalysis === null) {
                return null;
            }

            return [
                'format' => 'xml',
                'display_mime' => $mimeType,
                'summary_keys' => $xmlAnalysis['summary_keys'],
                'all_keys' => $xmlAnalysis['all_keys'],
                'has_redacted_sensitive_key' => $xmlAnalysis['has_redacted_sensitive_key'],
                'has_strict_pii_or_secret' => $xmlAnalysis['has_strict_pii_or_secret'],
            ];
        }

        return null;
    }

    /**
     * @param array<mixed> $decoded
     * @return array{
     *     summary_keys: list<string>,
     *     all_keys: list<string>,
     *     has_redacted_sensitive_key: bool,
     *     has_strict_pii_or_secret: bool
     * }|null
     */
    private function analyzeJsonData(array $decoded, bool $isRootApiPath): ?array
    {
        if ($decoded === []) {
            return null;
        }

        $hasRedactedSensitiveKey = false;

        if ($this->isList($decoded)) {
            $recordKeys = [];
            $validRecords = 0;

            foreach (array_slice($decoded, 0, 10) as $item) {
                if (!is_array($item) || $item === [] || $this->isList($item)) {
                    continue;
                }
                if ($this->isErrorOrTrivialEnvelope($item)) {
                    continue;
                }
                $validRecords++;
                foreach ($this->collectAssociativeKeys($item, 2, $hasRedactedSensitiveKey) as $k) {
                    $recordKeys[$k] = true;
                }
            }

            if ($validRecords === 0 || $recordKeys === []) {
                return null;
            }

            $keys = array_keys($recordKeys);

            return [
                'summary_keys' => $keys,
                'all_keys' => $keys,
                'has_redacted_sensitive_key' => $hasRedactedSensitiveKey,
                'has_strict_pii_or_secret' => $hasRedactedSensitiveKey || $this->hasNonEmptyStrictPiiOrSecret($decoded, 3),
            ];
        }

        // Top-level associative object
        if ($this->isErrorEnvelope($decoded)) {
            return null;
        }

        // Skip pure HATEOAS / API discovery metadata envelopes on root API paths (/api, /api/v1, /v1, ...)
        if ($isRootApiPath && $this->isRootApiMetadataEnvelope($decoded)) {
            return null;
        }

        // Check populated collection/entity wrapper keys and singular entity/config wrappers
        $wrapperLookup = array_fill_keys(self::COLLECTION_WRAPPER_KEYS, true);
        $singularWrapperLookup = array_fill_keys(self::SINGULAR_WRAPPER_KEYS, true);
        $summaryKeySet = [];
        $allKeySet = [];
        $hasPopulatedCollection = false;

        foreach ($decoded as $k => $v) {
            $rawKey = (string) $k;
            $keyStr = $this->sanitizeKeyName($rawKey, $hasRedactedSensitiveKey);
            if ($keyStr === '') {
                continue;
            }
            $snakeKey = $this->normalizeSnakeKey($keyStr);
            $isCollectionWrapper = isset($wrapperLookup[$snakeKey]);
            $isSingularWrapper = isset($singularWrapperLookup[$snakeKey]);
            if ((!$isCollectionWrapper && !$isSingularWrapper) || !is_array($v) || $v === []) {
                continue;
            }

            if ($this->isList($v)) {
                if (!$isCollectionWrapper) {
                    continue;
                }
                $nestedRecordKeys = [];
                $validItems = 0;
                foreach (array_slice($v, 0, 10) as $el) {
                    if (is_array($el) && $el !== [] && !$this->isList($el)) {
                        if ($this->isErrorOrTrivialEnvelope($el)) {
                            continue;
                        }
                        $validItems++;
                        foreach ($this->collectAssociativeKeys($el, 2, $hasRedactedSensitiveKey) as $nk) {
                            $nestedRecordKeys[$nk] = true;
                        }
                    } elseif ($this->isNamedEntityCollection($snakeKey) && $this->hasNonEmptyScalar($el)) {
                        $validItems++;
                    }
                }
                if ($validItems > 0) {
                    $hasPopulatedCollection = true;
                    $summaryKeySet[$keyStr] = true;
                    $allKeySet[$keyStr] = true;
                    foreach (array_keys($nestedRecordKeys) as $nk) {
                        $summaryKeySet[$nk] = true;
                        $allKeySet[$nk] = true;
                    }
                }
            } else {
                $isSensitiveWrapperKey = $this->findSensitiveKeys([$snakeKey]) !== [];
                $qualifies = $isCollectionWrapper
                    ? (!$this->isErrorOrTrivialEnvelope($v) && $this->hasMeaningfulDataObject($v))
                    : $this->isMeaningfulSingularWrapperObject($v, $hasRedactedSensitiveKey, $isSensitiveWrapperKey);

                if ($qualifies) {
                    $hasPopulatedCollection = true;
                    $summaryKeySet[$keyStr] = true;
                    $allKeySet[$keyStr] = true;
                    foreach ($this->collectAssociativeKeys($v, 2, $hasRedactedSensitiveKey) as $nk) {
                        $summaryKeySet[$nk] = true;
                        $allKeySet[$nk] = true;
                    }
                }
            }
        }

        if ($hasPopulatedCollection) {
            foreach ($this->collectAssociativeKeys($decoded, 1, $hasRedactedSensitiveKey) as $topKey) {
                $allKeySet[$topKey] = true;
            }

            return [
                'summary_keys' => array_keys($summaryKeySet),
                'all_keys' => array_keys($allKeySet),
                'has_redacted_sensitive_key' => $hasRedactedSensitiveKey,
                'has_strict_pii_or_secret' => $hasRedactedSensitiveKey || $this->hasNonEmptyStrictPiiOrSecret($decoded, 3),
            ];
        }

        // Fall back to checking whether the flat top-level object itself is a meaningful domain/record
        // or single-key credential/secret response
        if ($this->isErrorOrTrivialEnvelope($decoded)) {
            return null;
        }

        $metaLookup = array_fill_keys(self::META_ONLY_KEYS, true);
        $highRiskCredLookup = array_fill_keys(self::HIGH_RISK_CREDENTIAL_KEYS, true);
        $dataKeySet = [];
        $dataKeyCount = 0;
        $hasNonBooleanData = false;
        $hasSingleKeyCredential = false;

        foreach ($decoded as $k => $v) {
            $rawKey = (string) $k;
            $rawClass = $this->classifyRawKey($rawKey);
            $keyStr = $this->sanitizeKeyName($rawKey, $hasRedactedSensitiveKey);
            if ($keyStr === '') {
                continue;
            }
            $lowerKey = strtolower($keyStr);
            if (isset($metaLookup[$lowerKey])) {
                continue;
            }
            if (!$this->hasNonEmptyValue($v)) {
                continue;
            }

            $dataKeyCount++;
            $dataKeySet[$keyStr] = true;
            if (!is_bool($v)) {
                $hasNonBooleanData = true;
            }

            $snakeKey = $this->normalizeSnakeKey($keyStr);
            if (isset($highRiskCredLookup[$snakeKey]) && $this->hasNonEmptyScalar($v)) {
                $hasSingleKeyCredential = true;
            } elseif ($rawClass === 'secret' || $rawClass === 'pii') {
                $hasSingleKeyCredential = true;
            }
        }

        if ($dataKeyCount < 2 && !$hasSingleKeyCredential) {
            return null;
        }

        $allKeys = $this->collectAssociativeKeys($decoded, 3, $hasRedactedSensitiveKey);
        if (!$hasNonBooleanData && !$hasRedactedSensitiveKey && $this->findSensitiveKeys($allKeys) === []) {
            return null;
        }

        return [
            'summary_keys' => array_keys($dataKeySet),
            'all_keys' => $allKeys,
            'has_redacted_sensitive_key' => $hasRedactedSensitiveKey,
            'has_strict_pii_or_secret' => $hasRedactedSensitiveKey || $hasSingleKeyCredential || $this->hasNonEmptyStrictPiiOrSecret($decoded, 3),
        ];
    }

    /**
     * @return array{
     *     summary_keys: list<string>,
     *     all_keys: list<string>,
     *     has_redacted_sensitive_key: bool,
     *     has_strict_pii_or_secret: bool
     * }|null
     */
    private function analyzeXmlData(string $body): ?array
    {
        // Reject DTD/ENTITY declarations for strict XXE safety and HTML doctype rejection
        if (preg_match('/<!(?:doctype|entity)\b/i', $body) === 1) {
            return null;
        }

        if (!class_exists(\DOMDocument::class)) {
            return null;
        }

        $dom = new \DOMDocument();
        $prevErrors = libxml_use_internal_errors(true);
        $loaded = $dom->loadXML($body, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        libxml_use_internal_errors($prevErrors);

        if (!$loaded || $dom->documentElement === null) {
            return null;
        }

        $root = $dom->documentElement;
        $rootName = strtolower($root->localName ?: $root->tagName);
        if (in_array($rootName, self::IGNORED_XML_ROOTS, true)) {
            return null;
        }

        $hasRedactedSensitiveKey = false;
        $hasStrictPii = false;
        $metaLookup = array_fill_keys(self::META_ONLY_KEYS, true);
        $fieldKeys = [];
        $allKeys = [$this->sanitizeKeyName($rootName, $hasRedactedSensitiveKey)];

        $childElements = [];
        foreach ($root->childNodes as $child) {
            if ($child instanceof \DOMElement) {
                $childElements[] = $child;
            }
        }

        if ($childElements === []) {
            return null;
        }

        $nestedRecordCount = 0;
        foreach (array_slice($childElements, 0, 10) as $child) {
            $childName = $this->sanitizeKeyName(strtolower($child->localName ?: $child->tagName), $hasRedactedSensitiveKey);
            if ($childName === '') {
                continue;
            }
            $allKeys[] = $childName;

            $grandChildren = [];
            foreach ($child->childNodes as $gc) {
                if ($gc instanceof \DOMElement) {
                    $grandChildren[] = $gc;
                }
            }

            if ($grandChildren !== []) {
                $nestedRecordCount++;
                foreach ($grandChildren as $gc) {
                    $gcName = $this->sanitizeKeyName(strtolower($gc->localName ?: $gc->tagName), $hasRedactedSensitiveKey);
                    if ($gcName !== '' && !isset($metaLookup[$gcName]) && trim($gc->textContent) !== '') {
                        $fieldKeys[$gcName] = true;
                        $allKeys[] = $gcName;
                        if ($this->isStrictPiiOrSecretKey($gcName)) {
                            $hasStrictPii = true;
                        }
                    }
                }
            } elseif (!isset($metaLookup[$childName]) && trim($child->textContent) !== '') {
                $fieldKeys[$childName] = true;
                if ($this->isStrictPiiOrSecretKey($childName)) {
                    $hasStrictPii = true;
                }
            }
        }

        $summaryKeys = array_keys($fieldKeys);
        if ($nestedRecordCount === 0 && count($summaryKeys) < 2) {
            return null;
        }
        if ($summaryKeys === []) {
            return null;
        }

        return [
            'summary_keys' => $summaryKeys,
            'all_keys' => array_values(array_unique(array_filter($allKeys, static function (string $k): bool {
                return $k !== '';
            }))),
            'has_redacted_sensitive_key' => $hasRedactedSensitiveKey,
            'has_strict_pii_or_secret' => $hasRedactedSensitiveKey || $hasStrictPii,
        ];
    }

    /**
     * @param array<mixed> $obj
     */
    private function isRootApiMetadataEnvelope(array $obj): bool
    {
        if ($obj === [] || $this->isList($obj)) {
            return false;
        }

        $rootMetaLookup = array_fill_keys(self::ROOT_API_META_KEYS, true);
        foreach ($obj as $k => $_) {
            $rawKey = (string) $k;
            if ($this->classifyRawKey($rawKey) !== null) {
                return false;
            }
            $normalizedKey = $this->normalizeSnakeKey(trim($rawKey));
            if (!isset($rootMetaLookup[$normalizedKey])) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<mixed> $obj
     */
    private function isErrorEnvelope(array $obj): bool
    {
        $lowerMap = [];
        foreach ($obj as $k => $v) {
            $lowerMap[strtolower((string) $k)] = $v;
        }

        $hasErrorSignal = false;

        foreach (['error', 'errors', 'exception', 'fault', 'error_code', 'error_message'] as $errKey) {
            if (array_key_exists($errKey, $lowerMap)) {
                $errVal = $lowerMap[$errKey];
                if ($errVal !== null && $errVal !== false && $errVal !== '' && $errVal !== [] && $errVal !== 0) {
                    $hasErrorSignal = true;
                    break;
                }
            }
        }

        if (!$hasErrorSignal) {
            foreach (['ok', 'success', 'authenticated', 'authorized'] as $flagKey) {
                if (array_key_exists($flagKey, $lowerMap) && $lowerMap[$flagKey] === false) {
                    $hasErrorSignal = true;
                    break;
                }
            }
        }

        if (!$hasErrorSignal) {
            foreach (['status', 'code', 'statuscode', 'status_code'] as $codeKey) {
                if (!array_key_exists($codeKey, $lowerMap)) {
                    continue;
                }
                $st = $lowerMap[$codeKey];
                $numericCode = null;
                if (is_int($st)) {
                    $numericCode = $st;
                } elseif (is_string($st)) {
                    $trimmedSt = trim($st);
                    if ($trimmedSt !== '' && ctype_digit($trimmedSt)) {
                        $numericCode = (int) $trimmedSt;
                    } elseif ($codeKey === 'status' && in_array(strtolower($trimmedSt), self::ERROR_STATUS_VALUES, true)) {
                        $hasErrorSignal = true;
                        break;
                    }
                }

                if ($numericCode !== null && $numericCode >= 400) {
                    if ($codeKey !== 'code' || $numericCode <= 599 || isset($lowerMap['title']) || isset($lowerMap['message']) || isset($lowerMap['detail']) || isset($lowerMap['type']) || isset($lowerMap['error'])) {
                        $hasErrorSignal = true;
                        break;
                    }
                }
            }
        }

        if (!$hasErrorSignal) {
            foreach (['message', 'detail', 'msg'] as $msgKey) {
                if (isset($lowerMap[$msgKey]) && is_string($lowerMap[$msgKey])) {
                    if ($this->containsAuthOrErrorPhrase($lowerMap[$msgKey])) {
                        $hasErrorSignal = true;
                        break;
                    }
                }
            }
        }

        if (!$hasErrorSignal && isset($lowerMap['title']) && is_string($lowerMap['title'])) {
            if (preg_match('/^\s*(?:unauthenticated|unauthorized|forbidden|access\s+denied|not\s+found|bad\s+request|internal\s+server\s+error)\s*\.?\s*$/i', $lowerMap['title']) === 1) {
                $hasErrorSignal = true;
            }
        }

        if (!$hasErrorSignal) {
            return false;
        }

        // Only override an error signal if the payload actually carries real multi-record entity data
        // (e.g. a partial GraphQL response leaking user rows), NOT diagnostic objects like
        // {"reason":"token_expired","login_url":"/login"} or {"redirect":"/login"}.
        return !$this->hasRealEntityCollectionData($lowerMap);
    }

    private function containsAuthOrErrorPhrase(string $text): bool
    {
        return preg_match('/\b(?:unauthenticated|unauthorized|forbidden|access[\s_-]+denied|not[\s_-]+authorized|login[\s_-]+required|invalid[\s_-]+token|missing[\s_-]+token|token[\s_-]+expired|permission[\s_-]+denied|not[\s_-]+found|auth[\s_-]+error|authentication[\s_-]+required)\b/i', $text) === 1;
    }

    /**
     * Checks whether a lowercased top-level object contains actual entity record collections
     * (rather than diagnostic error metadata or validation error arrays).
     *
     * @param array<string, mixed> $lowerMap
     */
    private function hasRealEntityCollectionData(array $lowerMap): bool
    {
        foreach (self::COLLECTION_WRAPPER_KEYS as $ck) {
            if (!isset($lowerMap[$ck]) || !is_array($lowerMap[$ck]) || $lowerMap[$ck] === []) {
                continue;
            }

            $val = $lowerMap[$ck];
            if ($this->isList($val)) {
                if ($this->listContainsRealEntityRecords($val)) {
                    return true;
                }
                continue;
            }

            // Support 1-level nested collections under 'data' (e.g. GraphQL {"data":{"users":[...]}, "errors":[...]})
            if ($ck === 'data') {
                foreach ($val as $subVal) {
                    if (is_array($subVal) && $subVal !== [] && $this->isList($subVal) && $this->listContainsRealEntityRecords($subVal)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array<mixed> $list
     */
    private function listContainsRealEntityRecords(array $list): bool
    {
        $metaLookup = array_fill_keys(self::META_ONLY_KEYS, true);
        $diagLookup = array_fill_keys(self::DIAGNOSTIC_ERROR_KEYS, true);
        $realCount = 0;
        $hasSensitiveRecord = false;

        foreach (array_slice($list, 0, 10) as $el) {
            if (!is_array($el) || $el === [] || $this->isList($el)) {
                continue;
            }

            $nonDiagCount = 0;
            $elHasSensitive = false;
            foreach ($el as $k => $v) {
                $rawKey = (string) $k;
                if (!$this->hasNonEmptyValue($v)) {
                    continue;
                }
                $rawClass = $this->classifyRawKey($rawKey);
                if ($rawClass === 'pii' || $rawClass === 'secret') {
                    $nonDiagCount++;
                    $elHasSensitive = true;
                    continue;
                }
                $lowerKey = strtolower($rawKey);
                if (isset($metaLookup[$lowerKey]) || isset($diagLookup[$lowerKey])) {
                    continue;
                }
                $nonDiagCount++;
                if ($this->isStrictPiiOrSecretKey($rawKey)) {
                    $elHasSensitive = true;
                }
            }

            if ($nonDiagCount >= 2 || $elHasSensitive) {
                $realCount++;
                if ($elHasSensitive) {
                    $hasSensitiveRecord = true;
                }
            }
        }

        return $realCount >= 2 || ($realCount >= 1 && $hasSensitiveRecord);
    }

    /**
     * Checks whether an associative object under a singular wrapper key (user, order, config, ...)
     * holds >= 2 non-empty domain fields or at least 1 non-empty sensitive field.
     *
     * @param array<mixed> $obj
     */
    private function isMeaningfulSingularWrapperObject(array $obj, bool &$hasRedactedSensitiveKey, bool $isSensitiveWrapperKey = false): bool
    {
        if ($this->isErrorOrTrivialEnvelope($obj)) {
            return false;
        }

        $metaLookup = array_fill_keys(self::META_ONLY_KEYS, true);
        $nonMetaFieldCount = 0;

        foreach ($obj as $k => $v) {
            $rawKey = (string) $k;
            $rawClass = $this->classifyRawKey($rawKey);
            $cleanKey = $this->sanitizeKeyName($rawKey, $hasRedactedSensitiveKey);
            if ($cleanKey === '') {
                continue;
            }
            if (!$this->hasNonEmptyValue($v)) {
                continue;
            }

            if ($rawClass === 'pii' || $rawClass === 'secret') {
                return true;
            }

            $lowerKey = strtolower($cleanKey);
            if (isset($metaLookup[$lowerKey])) {
                continue;
            }

            $nonMetaFieldCount++;
            if ($this->findSensitiveKeys([$cleanKey]) !== []) {
                return true;
            }
        }

        if ($nonMetaFieldCount >= 2 || ($isSensitiveWrapperKey && $nonMetaFieldCount >= 1)) {
            return true;
        }

        return $this->hasNonEmptyStrictPiiOrSecret($obj, 2);
    }

    /**
     * @param array<mixed> $obj
     */
    private function isErrorOrTrivialEnvelope(array $obj): bool
    {
        if ($this->isErrorEnvelope($obj)) {
            return true;
        }

        $metaLookup = array_fill_keys(self::META_ONLY_KEYS, true);
        foreach ($obj as $k => $v) {
            $lowerKey = strtolower((string) $k);
            if (!isset($metaLookup[$lowerKey])) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<mixed> $obj
     */
    private function hasMeaningfulDataObject(array $obj): bool
    {
        $metaLookup = array_fill_keys(self::META_ONLY_KEYS, true);
        foreach ($obj as $k => $v) {
            $lowerKey = strtolower((string) $k);
            if (isset($metaLookup[$lowerKey])) {
                continue;
            }
            if ($v === null || (is_string($v) && trim($v) === '') || (is_array($v) && $v === [])) {
                continue;
            }

            return true;
        }

        return false;
    }

    private function isNamedEntityCollection(string $lowerKey): bool
    {
        return in_array($lowerKey, [
            'users',
            'orders',
            'customers',
            'invoices',
            'accounts',
            'payments',
            'transactions',
            'reports',
            'members',
            'clients',
            'employees',
            'sessions',
            'audit_logs',
            'contacts',
            'profiles',
            'patients',
            'leads',
            'tenants',
        ], true);
    }

    /**
     * @param mixed $val
     */
    private function hasNonEmptyScalar($val): bool
    {
        if (is_string($val)) {
            return trim($val) !== '';
        }

        return is_int($val) || is_float($val);
    }

    /**
     * @param mixed $val
     */
    private function hasNonEmptyValue($val): bool
    {
        if ($val === null) {
            return false;
        }
        if (is_string($val)) {
            return trim($val) !== '';
        }
        if (is_array($val)) {
            return $val !== [];
        }

        return true;
    }

    /**
     * @param array<mixed> $data
     * @return list<string>
     */
    private function collectAssociativeKeys(array $data, int $maxDepth, bool &$hasRedactedSensitiveKey = false): array
    {
        $keys = [];
        $this->walkKeys($data, $maxDepth, 0, $keys, $hasRedactedSensitiveKey);

        return array_keys($keys);
    }

    /**
     * @param array<mixed> $data
     * @param array<string, bool> $out
     */
    private function walkKeys(array $data, int $maxDepth, int $depth, array &$out, bool &$hasRedactedSensitiveKey): void
    {
        if ($depth > $maxDepth || count($out) >= 40) {
            return;
        }

        if ($this->isList($data)) {
            foreach (array_slice($data, 0, 5) as $el) {
                if (is_array($el)) {
                    $this->walkKeys($el, $maxDepth, $depth + 1, $out, $hasRedactedSensitiveKey);
                }
            }

            return;
        }

        foreach ($data as $k => $v) {
            $clean = $this->sanitizeKeyName((string) $k, $hasRedactedSensitiveKey);
            if ($clean !== '') {
                $out[$clean] = true;
            }
            if (is_array($v) && $depth < $maxDepth) {
                $this->walkKeys($v, $maxDepth, $depth + 1, $out, $hasRedactedSensitiveKey);
            }
            if (count($out) >= 40) {
                break;
            }
        }
    }

    /**
     * @param array<mixed> $data
     */
    private function hasNonEmptyStrictPiiOrSecret(array $data, int $maxDepth, int $depth = 0): bool
    {
        if ($depth > $maxDepth) {
            return false;
        }

        if ($this->isList($data)) {
            foreach (array_slice($data, 0, 10) as $el) {
                if (is_array($el) && $this->hasNonEmptyStrictPiiOrSecret($el, $maxDepth, $depth + 1)) {
                    return true;
                }
            }

            return false;
        }

        foreach ($data as $k => $v) {
            $rawKey = (string) $k;
            $rawClass = $this->classifyRawKey($rawKey);
            if (($rawClass === 'pii' || $rawClass === 'secret') && $this->hasNonEmptyValue($v)) {
                return true;
            }
            if ($rawClass === null && $this->isStrictPiiOrSecretKey($rawKey) && $this->hasNonEmptyValue($v) && !is_bool($v)) {
                return true;
            }
            if (is_array($v) && $depth < $maxDepth && $this->hasNonEmptyStrictPiiOrSecret($v, $maxDepth, $depth + 1)) {
                return true;
            }
        }

        return false;
    }

    private function isStrictPiiOrSecretKey(string $key): bool
    {
        $snake = $this->normalizeSnakeKey($key);
        if ($snake === '' || in_array($snake, ['csrf', 'xsrf', 'csrf_token', 'xsrf_token'], true)) {
            return false;
        }

        return preg_match('/(?:^|_)(?:email|emails|ssn|social_security|password|passwd|token|api_key|apikey|secret|private_key|jwt|card_number|credit_card|iban|bank_account|routing_number|address|phone|mobile|two_factor_secret|recovery_codes)(?:$|_)/', $snake) === 1;
    }

    private function normalizeSnakeKey(string $key): string
    {
        $snake = strtolower(preg_replace('/([a-z])([A-Z])/', '$1_$2', $key) ?? $key);

        return str_replace('-', '_', $snake);
    }

    /**
     * @param list<string> $keys
     * @return list<string>
     */
    private function findSensitiveKeys(array $keys): array
    {
        $exactLookup = array_fill_keys(self::SENSITIVE_FIELD_NAMES, true);
        $matched = [];

        foreach ($keys as $key) {
            $snake = $this->normalizeSnakeKey($key);
            if (in_array($snake, ['csrf', 'xsrf', 'csrf_token', 'xsrf_token'], true)) {
                continue;
            }
            if (
                isset($exactLookup[$snake])
                || preg_match('/(?:^|_)(?:email|password|password_hash|token|access_token|refresh_token|api_key|apikey|secret|jwt|credentials|ssn|phone|address|role|is_admin|permissions|salary|card|iban|users|customers|orders|invoices|payments|audit_logs|private)(?:$|_)/', $snake) === 1
            ) {
                $matched[$key] = true;
            }
        }

        return array_keys($matched);
    }

    /**
     * Detects raw PII or credential values appearing as JSON/XML object keys BEFORE character stripping.
     *
     * @return 'pii'|'secret'|'uuid'|null
     */
    private function classifyRawKey(string $key): ?string
    {
        $trimmed = trim($key);
        if ($trimmed === '') {
            return null;
        }

        // Email address (contains @ with a domain-like suffix)
        if (preg_match('/[^\s@]+@[^\s@]+\.[a-z]{2,}/i', $trimmed) === 1) {
            return 'pii';
        }

        // Known secret / token prefixes
        if (
            preg_match('/(?:^|[:\s\/])(?:sk_live_|sk_test_|pk_live_|pk_test_|rk_live_|rk_test_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xoxb-|xoxp-|xoxa-|xoxr-).+/i', $trimmed) === 1
            || preg_match('/(?:^|[:\s\/])(?:AKIA|ASIA)[0-9A-Z]{6,}/', $trimmed) === 1
            || preg_match('/(?:^|[:\s\/])AIza[0-9A-Za-z\-_]{4,}/', $trimmed) === 1
            || preg_match('/(?:^|[:\s\/])eyJ[A-Za-z0-9\-_]{4,}/', $trimmed) === 1
            || preg_match('/(?:^|[:\s\/])SG\.[A-Za-z0-9_\-.]{4,}/', $trimmed) === 1
            || preg_match('/(?:^|[:\s\/])sq0[A-Za-z0-9\-_]{4,}/', $trimmed) === 1
            || preg_match('/^Bearer\s+\S+/i', $trimmed) === 1
        ) {
            return 'secret';
        }

        // UUIDs (8-4-4-4-12)
        if (preg_match('/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i', $trimmed) === 1) {
            return 'uuid';
        }

        // SSN or phone-like digit sequences
        if (preg_match('/(?:^|[^\d])\d{3}-\d{2}-\d{4}(?:$|[^\d])/', $trimmed) === 1) {
            return 'pii';
        }
        if (
            preg_match('/^(?:\+?\d|\(\d{2,4}\))[\d\s\-().]{7,}$/', $trimmed) === 1
            && preg_match('/^\d{4}-\d{2}-\d{2}(?:$|[T\s])/', $trimmed) !== 1
        ) {
            $digitCount = preg_match_all('/\d/', $trimmed);
            if (is_int($digitCount) && $digitCount >= 9) {
                return 'pii';
            }
        }

        // Long hex or base64/high-entropy token keys (>= 20 chars)
        if (strlen($trimmed) >= 20) {
            if (
                preg_match('/^[0-9a-f]{20,}$/i', $trimmed) === 1
                && preg_match('/\d/', $trimmed) === 1
                && preg_match('/[a-f]/i', $trimmed) === 1
            ) {
                return 'secret';
            }

            if (!str_starts_with($trimmed, '/') && preg_match('/^[A-Za-z0-9+\/_=.-]{20,}$/', $trimmed) === 1) {
                $hasLower = preg_match('/[a-z]/', $trimmed) === 1;
                $hasUpper = preg_match('/[A-Z]/', $trimmed) === 1;
                $digitMatches = preg_match_all('/\d/', $trimmed);
                $digitCount = is_int($digitMatches) ? $digitMatches : 0;
                $hasBase64Punct = str_contains($trimmed, '+') || str_contains($trimmed, '/') || str_ends_with($trimmed, '=');
                $hasWordSeparators = str_contains($trimmed, '_') || str_contains($trimmed, '-');

                if ($hasLower && $hasUpper && $digitCount >= 2) {
                    return 'secret';
                }
                if ($hasBase64Punct && ($digitCount >= 1 || ($hasLower && $hasUpper))) {
                    return 'secret';
                }

                $entropy = $this->shannonEntropy($trimmed);
                if (
                    (!$hasWordSeparators && $entropy >= 4.2)
                    || $entropy >= 4.35
                    || ($hasLower && $hasUpper && $digitCount >= 1 && !$hasWordSeparators && $entropy >= 4.15)
                    || ($digitCount >= 3 && $entropy >= 4.1)
                ) {
                    return 'secret';
                }
            }
        }

        return null;
    }

    private function shannonEntropy(string $value): float
    {
        $len = strlen($value);
        if ($len === 0) {
            return 0.0;
        }

        $counts = count_chars($value, 1);
        $entropy = 0.0;
        foreach ($counts as $count) {
            $p = $count / $len;
            $entropy -= $p * log($p, 2.0);
        }

        return $entropy;
    }

    private function sanitizeKeyName(string $key, bool &$hasRedactedSensitiveKey = false): string
    {
        $classification = $this->classifyRawKey($key);
        if ($classification !== null) {
            if ($classification === 'pii' || $classification === 'secret') {
                $hasRedactedSensitiveKey = true;
            }

            return self::REDACTED_KEY_LABEL;
        }

        $clean = trim(preg_replace('/[^\w.-]/', '', $key) ?? '');
        if ($clean === '') {
            return '';
        }

        return strlen($clean) > 40 ? substr($clean, 0, 40) : $clean;
    }

    /**
     * PHP 7.4+ compatible sequential list check.
     *
     * @param array<mixed> $arr
     */
    private function isList(array $arr): bool
    {
        $expected = 0;
        foreach ($arr as $key => $_) {
            if ($key !== $expected) {
                return false;
            }
            $expected++;
        }

        return true;
    }
}
