<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final readonly class ScanResult
{
    /**
     * @param list<Finding> $findings
     * @param list<string> $errors
     * @param list<string> $scannedTargets
     */
    public function __construct(
        public array $findings,
        public int $targetsScanned,
        public int $rulesExecuted,
        public int $suppressedCount,
        public float $durationSeconds,
        public array $errors = [],
        public array $scannedTargets = [],
    ) {
    }

    /**
     * @return array<string, int>
     */
    public function countsBySeverity(): array
    {
        $counts = [
            Severity::Critical->value => 0,
            Severity::High->value => 0,
            Severity::Medium->value => 0,
            Severity::Low->value => 0,
            Severity::Info->value => 0,
        ];

        foreach ($this->findings as $finding) {
            $counts[$finding->severity->value]++;
        }

        return $counts;
    }

    /**
     * @return array<string, int>
     */
    public function countsByCategory(): array
    {
        $counts = [];
        foreach ($this->findings as $finding) {
            $cat = $finding->category->value;
            $counts[$cat] = ($counts[$cat] ?? 0) + 1;
        }
        arsort($counts);

        return $counts;
    }

    public function hasBlockingFindings(Severity $failOn): bool
    {
        foreach ($this->findings as $finding) {
            if ($finding->severity->meetsMinimum($failOn)) {
                return true;
            }
        }

        return false;
    }
}
