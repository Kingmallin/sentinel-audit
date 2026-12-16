<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\LiveHttp;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class LiveDebugErrorLeakRule extends AbstractRule
{
    /** @var array<string, array{regex: string, label: string, severity: Severity}> */
    private const SIGNATURES = [
        'laravel_ignition' => [
            'regex' => '/window\.ignite\(|Spatie\\\\Ignition|Facade\\\\Ignition|Whoops! There was an error/i',
            'label' => 'Laravel Ignition / Whoops debug error page',
            'severity' => Severity::Critical,
        ],
        'php_stack_trace' => [
            'regex' => '/(?:Fatal error|Uncaught Error|Uncaught Exception|Parse error):.*?in\s+\/[^\s]+\.php\s+on\s+line\s+\d+/i',
            'label' => 'PHP fatal error / internal filesystem path disclosure',
            'severity' => Severity::High,
        ],
        'sql_error' => [
            'regex' => '/SQLSTATE\[[0-9A-Z]{5}\]:|You have an error in your SQL syntax|PostgreSQL query failed|SQLite3::query/i',
            'label' => 'Raw database / SQL error message',
            'severity' => Severity::High,
        ],
    ];

    public function id(): string
    {
        return 'LIVE_DEBUG_ERROR_LEAK';
    }

    public function title(): string
    {
        return 'Verbose debug trace, PHP path, or SQL error leaked in live response';
    }

    public function description(): string
    {
        return 'Detects Laravel Ignition/Whoops debug screens, PHP fatal error stack traces, and raw SQL syntax errors exposed in live HTTP responses.';
    }

    public function category(): Category
    {
        return Category::LiveHttp;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-209';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->isLive() && ($target->metadata['probe_kind'] ?? 'page') === 'page';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        foreach (self::SIGNATURES as $key => $sig) {
            if (preg_match($sig['regex'], $target->content, $match, PREG_OFFSET_CAPTURE) === 1) {
                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Live HTTP response leaks %s.', $sig['label']),
                    remediation: 'Disable APP_DEBUG and PHP display_errors in production, and return generic error pages to clients while logging details server-side.',
                    line: $line,
                    snippet: $match[0][0],
                    severity: $sig['severity'],
                    metadata: ['signature' => $key],
                );
            }
        }

        return $findings;
    }
}
