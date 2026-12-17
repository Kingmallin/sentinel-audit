<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Cli\Application;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanResult;

final class JsonReporter implements ReporterInterface
{
    public function render(ScanResult $result): string
    {
        $payload = [
            'tool' => [
                'name' => 'sentinel-audit/sentinel-audit',
                'version' => Application::VERSION,
            ],
            'summary' => [
                'total_findings' => count($result->findings),
                'by_severity' => $result->countsBySeverity(),
                'by_category' => $result->countsByCategory(),
                'by_rule' => $result->countsByRule(),
                'targets_scanned' => $result->targetsScanned,
                'rules_executed' => $result->rulesExecuted,
                'suppressed' => $result->suppressedCount,
                'suppressed_breakdown' => $result->suppressedBreakdown,
                'duration_seconds' => $result->durationSeconds,
            ],
            'findings' => array_map(
                static fn (Finding $f): array => $f->toArray(),
                $result->findings
            ),
            'errors' => $result->errors,
        ];

        return json_encode(
            $payload,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        ) . "\n";
    }
}
