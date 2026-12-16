<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class ScanResult
{
    /** @var list<Finding> */
    public array $findings;
    public int $targetsScanned;
    public int $rulesExecuted;
    public int $suppressedCount;
    public float $durationSeconds;
    /** @var list<string> */
    public array $errors;
    /** @var list<string> */
    public array $scannedTargets;

    /**
     * @param list<Finding> $findings
     * @param list<string> $errors
     * @param list<string> $scannedTargets
     */
    public function __construct(
        array $findings,
        int $targetsScanned,
        int $rulesExecuted,
        int $suppressedCount,
        float $durationSeconds,
        array $errors = [],
        array $scannedTargets = []
    ) {
        $this->findings = $findings;
        $this->targetsScanned = $targetsScanned;
        $this->rulesExecuted = $rulesExecuted;
        $this->suppressedCount = $suppressedCount;
        $this->durationSeconds = $durationSeconds;
        $this->errors = $errors;
        $this->scannedTargets = $scannedTargets;
    }

    /**
     * @return array<string, int>
     */
    public function countsBySeverity(): array
    {
        $counts = [
            Severity::CRITICAL => 0,
            Severity::HIGH => 0,
            Severity::MEDIUM => 0,
            Severity::LOW => 0,
            Severity::INFO => 0,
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
