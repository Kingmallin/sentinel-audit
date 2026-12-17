<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\Config;
use SentinelAudit\Parsers\PhpAstParser;
use SentinelAudit\Parsers\PhpTaintAnalyzer;
use SentinelAudit\Parsers\ProjectSchema;
use SentinelAudit\Parsers\SchemaExtractor;

final class ScannerEngine
{
    private RuleRegistry $registry;
    private InlineSuppressionParser $suppressionParser;
    private BaselineManager $baselineManager;
    private SchemaExtractor $schemaExtractor;

    public function __construct(
        RuleRegistry $registry,
        ?InlineSuppressionParser $suppressionParser = null,
        ?BaselineManager $baselineManager = null,
        ?SchemaExtractor $schemaExtractor = null
    ) {
        $this->registry = $registry;
        $this->suppressionParser = $suppressionParser ?? new InlineSuppressionParser();
        $this->baselineManager = $baselineManager ?? new BaselineManager();
        $this->schemaExtractor = $schemaExtractor ?? new SchemaExtractor();
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $collectorErrors
     * @param list<string>|null $reportOnlyPaths Optional allowlist of relativePaths to report findings on (other targets provide context only, e.g. --changed mode)
     */
    public function scan(
        array $targets,
        Config $config,
        ?string $rootDir = null,
        array $collectorErrors = [],
        ?array $reportOnlyPaths = null
    ): ScanResult {
        $start = microtime(true);

        $schema = $config->autoDiscoverSchema
            ? $this->schemaExtractor->extract($targets, $config->knownTables, $config->knownColumns)
            : new ProjectSchema($config->knownTables, $config->knownColumns);

        $allRelativePaths = [];
        $seenAllRelativePaths = [];
        $targetsByPath = [];
        foreach ($targets as $t) {
            $normPath = self::normalizeRelativePath($t->relativePath);
            if (!isset($seenAllRelativePaths[$normPath])) {
                $seenAllRelativePaths[$normPath] = true;
                $allRelativePaths[] = $t->relativePath;
            }
            if ($t->isComposerAudit()) {
                $targetsByPath['__composer_audit__:' . $t->relativePath] = $t;
            } else {
                $targetsByPath[$t->relativePath] = $t;
            }
        }

        $reportFilter = null;
        if ($reportOnlyPaths !== null) {
            $reportFilter = [];
            foreach ($reportOnlyPaths as $p) {
                $reportFilter[self::normalizeRelativePath($p)] = true;
            }
        }

        $phpParser = new PhpAstParser();
        $taintAnalyzer = new PhpTaintAnalyzer();

        $context = new ScanContext(
            $config,
            $schema,
            $rootDir,
            $allRelativePaths,
            $targetsByPath,
            null, // Built lazily only when PHP_CROSS_FILE_TAINT runs
            $phpParser,
            $taintAnalyzer,
            null,
            null,
            null,
            null,
            null // Built lazily only when PHP symbol/cross-file rules run
        );

        $baselineFingerprints = $config->baseline !== null
            ? $this->baselineManager->load($config->baseline)
            : [];

        $enabledRules = array_values(array_filter(
            $this->registry->all(),
            static fn (RuleInterface $rule): bool => $config->isRuleEnabled($rule)
        ));

        $rawFindings = [];
        $inlineSuppressionsByPath = [];
        $errors = $collectorErrors;
        $reportedTargetCount = 0;
        $reportedPaths = [];
        $seenReportedPaths = [];

        foreach ($targets as $target) {
            $normTargetPath = self::normalizeRelativePath($target->relativePath);
            if ($reportFilter !== null && !isset($reportFilter[$normTargetPath])) {
                continue;
            }

            if (!isset($seenReportedPaths[$normTargetPath])) {
                $seenReportedPaths[$normTargetPath] = true;
                $reportedTargetCount++;
                $reportedPaths[] = $target->relativePath;
            }

            if ($target->isFile()) {
                $inlineSuppressionsByPath[$target->relativePath] = $this->suppressionParser->parse($target->content, $target->language);
            }

            foreach ($enabledRules as $rule) {
                if (!$rule->supports($target)) {
                    continue;
                }

                if ($config->isTargetExcludedForRule($rule->id(), $target->relativePath)) {
                    continue;
                }

                try {
                    $ruleFindings = $rule->analyze($target, $context);
                } catch (\Throwable $e) {
                    $errors[] = sprintf(
                        'Rule %s failed on %s: %s',
                        $rule->id(),
                        $target->relativePath,
                        $e->getMessage()
                    );
                    continue;
                }

                $severityOverride = $config->ruleConfig($rule->id())->severityOverride;

                foreach ($ruleFindings as $finding) {
                    if ($severityOverride !== null) {
                        $finding = $finding->withSeverity($severityOverride);
                    }

                    if (!$finding->severity->meetsMinimum($config->minSeverity)) {
                        continue;
                    }

                    $rawFindings[] = $finding;
                }
            }
        }

        // Deduplicate BEFORE suppression accounting so suppressedCount is exact
        $unique = [];
        $dedupedAll = [];
        foreach ($rawFindings as $finding) {
            $key = $finding->ruleId . '|' . $finding->target . '|' . ($finding->line ?? 0) . '|' . md5($finding->description);
            if (!isset($unique[$key])) {
                $unique[$key] = true;
                $dedupedAll[] = $finding;
            }
        }

        $findings = [];
        $suppressedBreakdown = ['inline' => 0, 'baseline' => 0, 'config' => 0];
        $suppressedDetails = [];

        foreach ($dedupedAll as $finding) {
            $inlineMap = $inlineSuppressionsByPath[$finding->target] ?? null;
            if ($inlineMap !== null) {
                $inlineMatch = $this->suppressionParser->matchSuppression($inlineMap, $finding->ruleId, $finding->line);
                if ($inlineMatch !== null) {
                    $suppressedBreakdown['inline']++;
                    $suppressedDetails[] = [
                        'rule_id' => $finding->ruleId,
                        'target' => $finding->target,
                        'line' => $finding->line,
                        'source' => 'inline',
                        'reason' => $inlineMatch['reason'],
                    ];
                    continue;
                }
            }

            if ($config->isFindingIgnored($finding)) {
                $suppressedBreakdown['config']++;
                $suppressedDetails[] = [
                    'rule_id' => $finding->ruleId,
                    'target' => $finding->target,
                    'line' => $finding->line,
                    'source' => 'config',
                    'reason' => null,
                ];
                continue;
            }

            if (isset($baselineFingerprints[$finding->fingerprint()])) {
                $suppressedBreakdown['baseline']++;
                $suppressedDetails[] = [
                    'rule_id' => $finding->ruleId,
                    'target' => $finding->target,
                    'line' => $finding->line,
                    'source' => 'baseline',
                    'reason' => null,
                ];
                continue;
            }

            $findings[] = $finding;
        }

        // Sort: highest severity first, then target path, then line number, then ruleId & description
        usort($findings, static function (Finding $a, Finding $b): int {
            $sevCmp = $b->severity->weight() <=> $a->severity->weight();
            if ($sevCmp !== 0) {
                return $sevCmp;
            }
            $targetCmp = strcmp($a->target, $b->target);
            if ($targetCmp !== 0) {
                return $targetCmp;
            }
            $lineCmp = ($a->line ?? 0) <=> ($b->line ?? 0);
            if ($lineCmp !== 0) {
                return $lineCmp;
            }
            $ruleCmp = strcmp($a->ruleId, $b->ruleId);
            if ($ruleCmp !== 0) {
                return $ruleCmp;
            }

            return strcmp($a->description, $b->description);
        });

        $totalSuppressed = $suppressedBreakdown['inline'] + $suppressedBreakdown['baseline'] + $suppressedBreakdown['config'];

        return new ScanResult(
            $findings,
            $reportedTargetCount,
            count($enabledRules),
            $totalSuppressed,
            round(microtime(true) - $start, 4),
            $errors,
            $reportedPaths,
            $suppressedBreakdown,
            $suppressedDetails
        );
    }

    private static function normalizeRelativePath(string $path): string
    {
        $normalized = str_replace('\\', '/', $path);
        $stripped = preg_replace('#^(?:\./|/)+#', '', $normalized);

        return $stripped !== null ? $stripped : $normalized;
    }
}
