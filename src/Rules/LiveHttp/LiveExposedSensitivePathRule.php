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
        return 'Verifies whether high-risk files (.env, .git/HEAD, phpinfo.php, composer.json, laravel.log, Ignition/Telescope) are publicly readable over HTTP using strict content signatures.';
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

        $match = null;
        if (
            str_ends_with($path, '/.env')
            && !$looksLikeHtml
            && preg_match('/^\s*(?:APP_KEY|DB_PASSWORD|DB_HOST|APP_ENV|JWT_SECRET|AWS_SECRET_ACCESS_KEY)=/m', $body) === 1
        ) {
            $isBypassPath = $rawPath !== '' && strtolower($rawPath) !== '/.env';
            $match = [
                'severity' => Severity::critical(),
                'detail' => $isBypassPath
                    ? sprintf('Environment file is publicly downloadable via encoded or unnormalized path (%s) and exposes live credentials/secrets.', $rawPath)
                    : 'Environment file (/.env) is publicly downloadable and exposes live credentials/secrets.',
                'fix' => $isBypassPath
                    ? 'Configure your web server root to public/, enforce dotfile deny rules after URI normalization (keep Nginx merge_slashes on; add trailing slashes to location/alias pairs; block encoded dot-segments at reverse proxies), and rotate all exposed secrets immediately.'
                    : 'Configure your web server root to public/ and deny access to dotfiles (/.env, /.git). Rotate all exposed secrets immediately.',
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
            ['probe_path' => $rawPath !== '' ? $rawPath : $path, 'normalized_path' => $path, 'status' => $status],
        )];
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
