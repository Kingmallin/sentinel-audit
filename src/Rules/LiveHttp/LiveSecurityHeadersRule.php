<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\LiveHttp;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class LiveSecurityHeadersRule extends AbstractRule
{
    public function id(): string
    {
        return 'LIVE_SECURITY_HEADERS';
    }

    public function title(): string
    {
        return 'Missing HTTP security headers or server version disclosure';
    }

    public function description(): string
    {
        return 'Audits live HTTP responses for missing HSTS, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and version-leaking Server/X-Powered-By headers.';
    }

    public function category(): Category
    {
        return Category::LiveHttp;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
    }

    public function cwe(): ?string
    {
        return 'CWE-693';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (!$target->isLive()) {
            return false;
        }

        // Only audit primary HTML page responses (not linked JS files or sensitive path probes)
        return ($target->metadata['probe_kind'] ?? 'page') === 'page';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $headers = $target->metadata['headers'] ?? [];
        if (!is_array($headers)) {
            return [];
        }

        $url = (string) ($target->metadata['url'] ?? $target->identifier);
        $isHttps = str_starts_with(strtolower($url), 'https://');
        $findings = [];

        $required = (array) $this->option($context, 'required_headers', [
            'content-security-policy',
            'x-content-type-options',
            'x-frame-options',
            'referrer-policy',
            'strict-transport-security',
        ]);

        foreach ($required as $header) {
            $h = strtolower((string) $header);

            if ($h === 'strict-transport-security' && !$isHttps) {
                continue;
            }

            if ($h === 'x-frame-options') {
                $csp = strtolower((string) ($headers['content-security-policy'] ?? ''));
                if (isset($headers['x-frame-options']) || str_contains($csp, 'frame-ancestors')) {
                    continue;
                }
            }

            if (!isset($headers[$h]) || trim((string) $headers[$h]) === '') {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Live response from %s is missing the "%s" security header.', $url, $h),
                    remediation: $this->remediationFor($h),
                    severity: in_array($h, ['content-security-policy', 'strict-transport-security'], true)
                        ? Severity::Medium
                        : Severity::Low,
                    metadata: ['missing_header' => $h],
                );
            }
        }

        // Check X-Content-Type-Options value if present
        if (isset($headers['x-content-type-options']) && strtolower(trim((string) $headers['x-content-type-options'])) !== 'nosniff') {
            $findings[] = $this->finding(
                target: $target,
                description: sprintf('X-Content-Type-Options is set to "%s" instead of "nosniff".', (string) $headers['x-content-type-options']),
                remediation: 'Set header: X-Content-Type-Options: nosniff.',
                severity: Severity::Low,
            );
        }

        // Check information disclosure headers
        if (isset($headers['x-powered-by']) && trim((string) $headers['x-powered-by']) !== '') {
            $findings[] = $this->finding(
                target: $target,
                description: sprintf('Response discloses backend technology stack via X-Powered-By: %s.', (string) $headers['x-powered-by']),
                remediation: 'Set expose_php = Off in php.ini and strip X-Powered-By headers in Nginx/Apache/middleware.',
                snippet: 'X-Powered-By: ' . (string) $headers['x-powered-by'],
                severity: Severity::Low,
            );
        }

        if (isset($headers['server']) && preg_match('/\/\d+\.\d+/', (string) $headers['server']) === 1) {
            $findings[] = $this->finding(
                target: $target,
                description: sprintf('Response discloses exact web server version via Server: %s.', (string) $headers['server']),
                remediation: 'Configure server_tokens off (Nginx) or ServerTokens Prod (Apache) to hide version banners.',
                snippet: 'Server: ' . (string) $headers['server'],
                severity: Severity::Info,
            );
        }

        return $findings;
    }

    private function remediationFor(string $header): string
    {
        return match ($header) {
            'strict-transport-security' => 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.',
            'content-security-policy' => 'Define a restrictive Content-Security-Policy header (avoiding unsafe-inline / unsafe-eval where possible).',
            'x-content-type-options' => 'Add X-Content-Type-Options: nosniff to prevent MIME-sniffing attacks.',
            'x-frame-options' => 'Add X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors to prevent clickjacking.',
            'referrer-policy' => 'Add Referrer-Policy: strict-origin-when-cross-origin to prevent leaking sensitive URLs.',
            default => sprintf('Configure the "%s" response header at your web server or Laravel middleware.', $header),
        };
    }
}
