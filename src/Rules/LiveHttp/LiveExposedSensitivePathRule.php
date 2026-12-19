<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\LiveHttp;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class LiveExposedSensitivePathRule extends AbstractRule
{
    /** @var list<string> */
    private const LIVE_ENV_SUFFIXES = [
        '/.env',
        '/.env.local',
        '/.env.production',
        '/.env.prod',
        '/.env.staging',
        '/.env.stage',
        '/.env.dev',
        '/.env.development',
        '/.env.backup',
        '/.env.bak',
        '/.env.old',
        '/.env.save',
        '/.env.orig',
        '/.env.swp',
    ];

    /** @var list<string> */
    private const EXAMPLE_ENV_SUFFIXES = [
        '/.env.example',
        '/.env.sample',
        '/.env.dist',
        '/.env.template',
    ];

    private const ENV_KEY_PATTERN = '/^[ \t]*(?:export[ \t]+)?(?:APP_KEY|APP_ENV|APP_SECRET|APP_URL|DB_PASSWORD|DB_PASS|DB_HOST|DB_USER|DB_USERNAME|DB_DATABASE|DATABASE_URL|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|JWT_SECRET|AUTH_SECRET|API_KEY|SECRET_KEY|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET|MAIL_PASSWORD|REDIS_PASSWORD|SESSION_SECRET)=/m';

    /** @var list<string> */
    private const SECRET_ENV_KEYS = [
        'APP_KEY',
        'APP_SECRET',
        'DB_PASSWORD',
        'DB_PASS',
        'MYSQL_PASSWORD',
        'MYSQL_ROOT_PASSWORD',
        'JWT_SECRET',
        'AUTH_SECRET',
        'SESSION_SECRET',
        'SECRET_KEY',
        'API_KEY',
        'STRIPE_SECRET',
        'AWS_SECRET_ACCESS_KEY',
        'MAIL_PASSWORD',
        'REDIS_PASSWORD',
    ];

    /** @var list<string> */
    private const PLACEHOLDER_EXACT_VALUES = [
        '',
        'null',
        'none',
        'nil',
        'false',
        'true',
        '~',
        '-',
        'secret',
        'password',
        'passwd',
        'pass',
        'pwd',
        'changeme',
        'change_me',
        'change-me',
        'changeit',
        'change_it',
        'change-it',
        'replaceme',
        'replace_me',
        'replace-me',
        'todo',
        'tbd',
        'fixme',
        'example',
        'sample',
        'test',
        'testing',
        'demo',
        'dummy',
        'fake',
        'placeholder',
        'default',
        'root',
        'admin',
        'user',
        'local',
        'dev',
        'development',
        'homestead',
        'forge',
        'sail',
        'laravel',
        'symfony',
        'postgres',
        'mysql',
        'mariadb',
        'redis',
        'db_password',
        'db_pass',
        'db_user',
        'db_username',
        'db_name',
        'secret_key',
        'your_secret',
        'mysecret',
        'api_key',
        'jwt_secret',
        'app_secret',
        'somerandomstring',
    ];

    public function id(): string
    {
        return 'LIVE_EXPOSED_SENSITIVE_PATH';
    }

    public function title(): string
    {
        return 'Sensitive internal file or debug endpoint publicly accessible';
    }

    public function description(): string
    {
        return 'Verifies whether high-risk files (.env, .env.* variants, .git/HEAD, phpinfo.php, composer.json, composer.lock, laravel.log, Ignition/Telescope) are publicly readable over HTTP using strict content signatures.';
    }

    public function category(): Category
    {
        return Category::liveHttp();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::critical();
    }

    public function cwe(): ?string
    {
        return 'CWE-538';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->isLive() && ($target->metadata['probe_kind'] ?? '') === 'sensitive_path';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $status = (int) ($target->metadata['status'] ?? 0);
        if ($status < 200 || $status >= 300) {
            return [];
        }

        $rawPath = (string) ($target->metadata['probe_path'] ?? '');
        $path = $this->normalizeProbePath($rawPath);
        $body = $target->content;
        $url = (string) ($target->metadata['url'] ?? $target->identifier);
        $looksLikeHtml = $this->looksLikeHtmlPage($body);

        $matchedLiveEnv = $this->matchSuffix($path, self::LIVE_ENV_SUFFIXES);
        $matchedExampleEnv = $matchedLiveEnv === null ? $this->matchSuffix($path, self::EXAMPLE_ENV_SUFFIXES) : null;
        $hasEnvKeys = !$looksLikeHtml && preg_match(self::ENV_KEY_PATTERN, $body) === 1;

        $match = null;
        if ($matchedLiveEnv !== null && $hasEnvKeys) {
            $isBypassPath = $rawPath !== '' && strtolower($rawPath) !== $matchedLiveEnv;
            $match = [
                'severity' => Severity::critical(),
                'detail' => $isBypassPath
                    ? sprintf('Environment file is publicly downloadable via encoded or unnormalized path (%s) and exposes live credentials/secrets.', $rawPath)
                    : sprintf('Environment file (%s) is publicly downloadable and exposes live credentials/secrets.', $matchedLiveEnv),
                'fix' => $isBypassPath
                    ? 'Configure your web server root to public/, enforce dotfile deny rules after URI normalization (keep Nginx merge_slashes on; add trailing slashes to location/alias pairs; block encoded dot-segments at reverse proxies), and rotate all exposed secrets immediately.'
                    : 'Configure your web server root to public/ and deny access to dotfiles (/.env, /.env.*, /.git). Rotate all exposed secrets immediately.',
            ];
        } elseif ($matchedExampleEnv !== null && $hasEnvKeys) {
            $hasRealSecret = $this->containsNonPlaceholderSecret($body);
            $match = $hasRealSecret
                ? [
                    'severity' => Severity::high(),
                    'detail' => sprintf('Environment template file (%s) is publicly downloadable over HTTP and appears to contain non-placeholder secret values in addition to exposing project root files.', $matchedExampleEnv),
                    'fix' => 'Point the web server document root strictly to public/, deny HTTP access to all /.env* files, remove real credentials from example/template files, and rotate any exposed secrets immediately.',
                ]
                : [
                    'severity' => Severity::medium(),
                    'detail' => sprintf('Environment template file (%s) is publicly downloadable over HTTP, confirming the webroot points to the project root instead of public/ and leaking environment variable names and infrastructure layout.', $matchedExampleEnv),
                    'fix' => 'Point the web server document root strictly to public/ (never the project root) and deny HTTP access to dotfiles (/.env, /.env.*, /.git).',
                ];
        } elseif (str_ends_with($path, '/.git/head') && !$looksLikeHtml && preg_match('/^ref:\s+refs\/heads\//m', $body) === 1) {
            $match = [
                'severity' => Severity::critical(),
                'detail' => 'Git repository metadata (/.git/HEAD) is publicly accessible, enabling full source code extraction.',
                'fix' => 'Block all HTTP access to /.git/* in Nginx/Apache and remove .git directories from deployed artifacts.',
            ];
        } elseif (str_contains($path, 'phpinfo') && (stripos($body, 'php version') !== false && stripos($body, 'configuration') !== false)) {
            $match = [
                'severity' => Severity::high(),
                'detail' => 'phpinfo() output is publicly reachable, exposing PHP configuration, paths, and environment variables.',
                'fix' => 'Delete phpinfo.php from the server immediately.',
            ];
        } elseif (str_ends_with($path, '/composer.json') && !$looksLikeHtml && str_contains($body, '"require"') && str_starts_with(ltrim($body), '{')) {
            $match = [
                'severity' => Severity::medium(),
                'detail' => 'composer.json is publicly downloadable, revealing exact backend package versions for targeted exploits.',
                'fix' => 'Point the web server document root to public/ so project root files cannot be fetched.',
            ];
        } elseif (str_ends_with($path, '/composer.lock') && !$looksLikeHtml && str_contains($body, '"packages"') && str_starts_with(ltrim($body), '{')) {
            $match = [
                'severity' => Severity::medium(),
                'detail' => 'composer.lock is publicly downloadable, exposing exact installed package versions for targeted CVE attacks.',
                'fix' => 'Point the web server document root to public/ and deny direct HTTP access to composer.json and composer.lock.',
            ];
        } elseif (str_contains($path, 'laravel.log') && !$looksLikeHtml && preg_match('/\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\]\s+\w+\.(?:ERROR|CRITICAL|WARNING|INFO):/', $body) === 1) {
            $match = [
                'severity' => Severity::critical(),
                'detail' => 'Application log file (laravel.log) is publicly accessible and may contain stack traces, tokens, or PII.',
                'fix' => 'Move storage/ outside the webroot and deny direct HTTP access to /storage/logs/.',
            ];
        } elseif (str_contains($path, '_ignition/health-check') && !$looksLikeHtml && str_contains($body, 'can_execute_commands')) {
            $match = [
                'severity' => Severity::critical(),
                'detail' => 'Laravel Ignition debug endpoint (/_ignition/health-check) is enabled and reachable in a live deployment.',
                'fix' => 'Set APP_DEBUG=false and remove dev dependencies (composer install --no-dev) in production.',
            ];
        } elseif (str_contains($path, '/telescope') && (stripos($body, 'laravel telescope') !== false || str_contains($body, 'window.Telescope'))) {
            $match = [
                'severity' => Severity::high(),
                'detail' => 'Laravel Telescope dashboard appears publicly accessible without authentication, potentially exposing requests, queries, and headers.',
                'fix' => 'Restrict Telescope::auth() gate to authorized administrators and disable Telescope in production unless strictly protected.',
            ];
        }

        if ($match === null) {
            return [];
        }

        return [$this->finding(
            $target,
            sprintf('%s (%s returned HTTP %d).', $match['detail'], $url, $status),
            $match['fix'],
            null,
            sprintf('GET %s -> HTTP %d', $url, $status),
            $match['severity'],
            null,
            ['probe_path' => $rawPath !== '' ? $rawPath : $path, 'normalized_path' => $path, 'status' => $status]
        )];
    }

    /**
     * @param list<string> $suffixes
     */
    private function matchSuffix(string $path, array $suffixes): ?string
    {
        foreach ($suffixes as $suffix) {
            if (str_ends_with($path, $suffix)) {
                return $suffix;
            }
        }

        return null;
    }

    /**
     * Checks whether an exposed .env template/example file contains any non-placeholder secret value.
     * Never exposes or returns the raw value itself.
     */
    private function containsNonPlaceholderSecret(string $body): bool
    {
        $secretLookup = array_fill_keys(self::SECRET_ENV_KEYS, true);
        $lines = preg_split('/\R/', $body) ?: [];

        foreach ($lines as $line) {
            $trimmed = ltrim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            if (preg_match('/^(?:export\s+)?([A-Z][A-Z0-9_]*)=(.*)$/', $trimmed, $m) !== 1) {
                continue;
            }

            $key = $m[1];
            $val = $this->parseEnvValue($m[2]);
            if ($val === '') {
                continue;
            }

            if ($key === 'DATABASE_URL') {
                if (preg_match('/^[a-z][a-z0-9+.-]*:\/\/[^:\/\s@]+:([^@\s]+)@/i', $val, $urlMatch) === 1) {
                    $dbPass = rawurldecode($urlMatch[1]);
                    if (!$this->isPlaceholderSecretValue($key, $dbPass)) {
                        return true;
                    }
                }
                continue;
            }

            $isSecretKey = isset($secretLookup[$key])
                || preg_match('/(?:_SECRET|_PASSWORD|_PASS|_TOKEN|_API_KEY|_ACCESS_KEY|_PRIVATE_KEY)$/', $key) === 1;
            if (!$isSecretKey) {
                continue;
            }

            if (!$this->isPlaceholderSecretValue($key, $val)) {
                return true;
            }
        }

        return false;
    }

    private function parseEnvValue(string $raw): string
    {
        $val = trim($raw);
        if ($val === '' || str_starts_with($val, '#')) {
            return '';
        }

        // Handle double-quoted values (with optional trailing # comment) before stripping '#'
        if ($val[0] === '"') {
            if (preg_match('/^"((?:[^"\\\\]|\\\\.)*)"(?:\s*(?:#.*)?)?$/', $val, $m) === 1) {
                return trim(str_replace(['\\"', '\\\\'], ['"', '\\'], $m[1]));
            }
        }

        // Handle single-quoted values (with optional trailing # comment) before stripping '#'
        if ($val[0] === "'") {
            if (preg_match("/^'([^']*)'(?:\\s*(?:#.*)?)?$/", $val, $m) === 1) {
                return trim($m[1]);
            }
        }

        // Strip inline unquoted comment
        $stripped = preg_replace('/\s+#.*$/', '', $val);

        return trim($stripped !== null ? $stripped : $val);
    }

    private function isPlaceholderSecretValue(string $key, string $val): bool
    {
        $trimmed = trim($val);
        $lower = strtolower($trimmed);

        if ($trimmed === '' || in_array($lower, self::PLACEHOLDER_EXACT_VALUES, true)) {
            return true;
        }

        if ($lower === strtolower($key)) {
            return true;
        }

        // Template / variable interpolation syntax: <...>, [...], ${...}, {{...}}, $VAR
        if (
            (str_starts_with($trimmed, '<') && str_ends_with($trimmed, '>'))
            || (str_starts_with($trimmed, '[') && str_ends_with($trimmed, ']'))
            || preg_match('/\$\{[^}]+\}|\{\{[^}]+\}\}/', $trimmed) === 1
            || preg_match('/^\$[A-Z_][A-Z0-9_]*$/', $trimmed) === 1
        ) {
            return true;
        }

        // Common placeholder prefixes/suffixes/markers
        if (
            preg_match('/^(?:your|my|enter|insert|put|replace|change|set|example|dummy|fake|test|sample|placeholder)[_\-\s]/i', $trimmed) === 1
            || preg_match('/[_\-](?:here|example|placeholder|changeme|changeit|dummy|fake)$/i', $trimmed) === 1
            || preg_match('/(?:changeme|changeit|replace[_\-]?with|your[_\-]|example|placeholder|dummy|fake|insert[_\-]|todo)/i', $trimmed) === 1
        ) {
            return true;
        }

        // Repeated filler characters or trivial sequences (xxx, ***, ..., 0000, 123456)
        if (
            preg_match('/^(?:x+|X+|\*+|\.+|0+|123456(?:7890?)?)$/', $trimmed) === 1
            || preg_match('/(?:xxx|XXX|\*\*\*|\.\.\.)/', $trimmed) === 1
        ) {
            return true;
        }

        if ($key === 'APP_KEY') {
            if (strlen($trimmed) < 20 || preg_match('/^(.)\1+$/', $trimmed) === 1) {
                return true;
            }
            if (str_starts_with($lower, 'base64:')) {
                $encoded = substr($trimmed, 7);
                $unpadded = rtrim($encoded, '=');
                if (strlen($unpadded) < 13 || preg_match('/^(.)\1+$/', $unpadded) === 1) {
                    return true;
                }
                $decoded = base64_decode($encoded, true);
                if (is_string($decoded) && $decoded !== '' && preg_match('/^(.)\1+$/s', $decoded) === 1) {
                    return true;
                }
            }

            return false;
        }

        // Require at least 6 characters for general secret values
        if (strlen($trimmed) < 6) {
            return true;
        }

        // Reject single repeated char like "aaaaaaaa"
        if (preg_match('/^(.)\1+$/', $trimmed) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Normalizes an HTTP probe path (up to 2 passes of rawurldecode, matrix parameter stripping,
     * slash normalization, and dot-segment collapse) so encoded/unnormalized dotfile bypass probes
     * cleanly match their target signature checks.
     */
    private function normalizeProbePath(string $rawPath): string
    {
        $clean = $rawPath;
        $qPos = strpos($clean, '?');
        if ($qPos !== false) {
            $clean = substr($clean, 0, $qPos);
        }
        $hPos = strpos($clean, '#');
        if ($hPos !== false) {
            $clean = substr($clean, 0, $hPos);
        }

        for ($i = 0; $i < 2; $i++) {
            $next = rawurldecode($clean);
            if ($next === $clean) {
                break;
            }
            $clean = $next;
        }

        $clean = strtolower(str_replace('\\', '/', $clean));
        $segments = explode('/', $clean);
        $stack = [];

        foreach ($segments as $seg) {
            $semiPos = strpos($seg, ';');
            if ($semiPos !== false) {
                $seg = substr($seg, 0, $semiPos);
            }
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($stack);
                continue;
            }
            $stack[] = $seg;
        }

        return '/' . implode('/', $stack);
    }

    private function looksLikeHtmlPage(string $body): bool
    {
        $head = ltrim(substr($body, 0, 2048));

        return preg_match('/<!doctype\s+html\b|<html[\s>]/i', $head) === 1;
    }
}
