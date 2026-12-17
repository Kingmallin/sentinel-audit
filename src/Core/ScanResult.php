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
    /** @var array{inline: int, baseline: int, config: int} */
    public array $suppressedBreakdown;
    /** @var list<array{rule_id: string, target: string, line: ?int, source: string, reason: ?string}> */
    public array $suppressedDetails;

    /**
     * @param list<Finding> $findings
     * @param list<string> $errors
     * @param list<string> $scannedTargets
     * @param array{inline?: int, baseline?: int, config?: int} $suppressedBreakdown
     * @param list<array{rule_id: string, target: string, line: ?int, source: string, reason: ?string}> $suppressedDetails
     */
    public function __construct(
        array $findings,
        int $targetsScanned,
        int $rulesExecuted,
        int $suppressedCount,
        float $durationSeconds,
        array $errors = [],
        array $scannedTargets = [],
        array $suppressedBreakdown = [],
        array $suppressedDetails = []
    ) {
        $this->findings = $findings;
        $this->targetsScanned = $targetsScanned;
        $this->rulesExecuted = $rulesExecuted;
        $this->suppressedCount = $suppressedCount;
        $this->durationSeconds = $durationSeconds;
        $this->errors = $errors;
        $this->scannedTargets = $scannedTargets;
        $this->suppressedBreakdown = [
            'inline' => (int) ($suppressedBreakdown['inline'] ?? 0),
            'baseline' => (int) ($suppressedBreakdown['baseline'] ?? 0),
            'config' => (int) ($suppressedBreakdown['config'] ?? 0),
        ];
        $this->suppressedDetails = $suppressedDetails;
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
        uksort($counts, static function (string $a, string $b) use ($counts): int {
            $cmp = $counts[$b] <=> $counts[$a];

            return $cmp !== 0 ? $cmp : strcmp($a, $b);
        });

        return $counts;
    }

    /**
     * @return array<string, int>
     */
    public function countsByRule(): array
    {
        $counts = [];
        foreach ($this->findings as $finding) {
            $counts[$finding->ruleId] = ($counts[$finding->ruleId] ?? 0) + 1;
        }
        uksort($counts, static function (string $a, string $b) use ($counts): int {
            $cmp = $counts[$b] <=> $counts[$a];

            return $cmp !== 0 ? $cmp : strcmp($a, $b);
        });

        return $counts;
    }

    /**
     * @return array<string, list<Finding>>
     */
    public function groupByRule(): array
    {
        $groups = [];
        foreach ($this->findings as $finding) {
            $groups[$finding->ruleId][] = $finding;
        }

        uasort($groups, static function (array $a, array $b): int {
            $maxA = 0;
            foreach ($a as $f) {
                $maxA = max($maxA, $f->severity->weight());
            }
            $maxB = 0;
            foreach ($b as $f) {
                $maxB = max($maxB, $f->severity->weight());
            }
            if ($maxA !== $maxB) {
                return $maxB <=> $maxA;
            }
            if (count($a) !== count($b)) {
                return count($b) <=> count($a);
            }

            return strcmp($a[0]->ruleId, $b[0]->ruleId);
        });

        return $groups;
    }

    /**
     * @return array<string, list<Finding>>
     */
    public function groupByFile(): array
    {
        $groups = [];
        foreach ($this->findings as $finding) {
            $groups[$finding->target][] = $finding;
        }

        foreach ($groups as &$items) {
            usort($items, static function (Finding $a, Finding $b): int {
                $lineCmp = ($a->line ?? 0) <=> ($b->line ?? 0);
                if ($lineCmp !== 0) {
                    return $lineCmp;
                }

                $sevCmp = $b->severity->weight() <=> $a->severity->weight();
                if ($sevCmp !== 0) {
                    return $sevCmp;
                }

                $ruleCmp = strcmp($a->ruleId, $b->ruleId);
                if ($ruleCmp !== 0) {
                    return $ruleCmp;
                }

                return strcmp($a->description, $b->description);
            });
        }
        unset($items);

        uasort($groups, static function (array $a, array $b): int {
            $maxA = 0;
            foreach ($a as $f) {
                $maxA = max($maxA, $f->severity->weight());
            }
            $maxB = 0;
            foreach ($b as $f) {
                $maxB = max($maxB, $f->severity->weight());
            }
            if ($maxA !== $maxB) {
                return $maxB <=> $maxA;
            }
            if (count($a) !== count($b)) {
                return count($b) <=> count($a);
            }

            return strcmp($a[0]->target, $b[0]->target);
        });

        return $groups;
    }

    /**
     * @return array<string, list<Finding>>
     */
    public function groupBySeverity(): array
    {
        $bands = [
            Severity::CRITICAL => [],
            Severity::HIGH => [],
            Severity::MEDIUM => [],
            Severity::LOW => [],
            Severity::INFO => [],
        ];

        foreach ($this->findings as $finding) {
            $bands[$finding->severity->value][] = $finding;
        }

        return array_filter($bands, static fn (array $items): bool => $items !== []);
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
