<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanResult;

final class JsonReporter implements ReporterInterface
{
    public function render(ScanResult $result): string
    {
        $payload = [
            'tool' => [
                'name' => 'kingmallin/sentinel-audit',
                'version' => '1.1.0',
            ],
            'summary' => [
                'total_findings' => count($result->findings),
                'by_severity' => $result->countsBySeverity(),
                'by_category' => $result->countsByCategory(),
                'targets_scanned' => $result->targetsScanned,
                'rules_executed' => $result->rulesExecuted,
                'suppressed' => $result->suppressedCount,
                'duration_seconds' => $result->durationSeconds,
            ],
            'findings' => array_map(
                static fn (Finding $f): array => $f->toArray(),
                $result->findings
            ),
            'errors' => $result->errors,
        ];

        return json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
    }
}
