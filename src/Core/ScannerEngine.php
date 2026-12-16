<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\Config;
use SentinelAudit\Parsers\CrossFileTaintIndex;
use SentinelAudit\Parsers\PhpAstParser;
use SentinelAudit\Parsers\ProjectSchema;
use SentinelAudit\Parsers\SchemaExtractor;

final class ScannerEngine
{
    private InlineSuppressionParser $suppressionParser;
    private BaselineManager $baselineManager;
    private SchemaExtractor $schemaExtractor;

    public function __construct(
        private readonly RuleRegistry $registry,
        ?InlineSuppressionParser $suppressionParser = null,
        ?BaselineManager $baselineManager = null,
        ?SchemaExtractor $schemaExtractor = null,
    ) {
        $this->suppressionParser = $suppressionParser ?? new InlineSuppressionParser();
        $this->baselineManager = $baselineManager ?? new BaselineManager();
        $this->schemaExtractor = $schemaExtractor ?? new SchemaExtractor();
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $collectorErrors
     */
    public function scan(
        array $targets,
        Config $config,
        ?string $rootDir = null,
        array $collectorErrors = [],
    ): ScanResult {
        $start = microtime(true);

        $schema = $config->autoDiscoverSchema
            ? $this->schemaExtractor->extract($targets, $config->knownTables, $config->knownColumns)
            : new ProjectSchema($config->knownTables, $config->knownColumns);

        $allRelativePaths = [];
        $targetsByPath = [];
        foreach ($targets as $t) {
            $allRelativePaths[] = $t->relativePath;
            $targetsByPath[$t->relativePath] = $t;
        }

        $phpParser = new PhpAstParser();
        $crossFileIndex = CrossFileTaintIndex::build($targets, $phpParser);

        $context = new ScanContext(
            config: $config,
            schema: $schema,
            rootDir: $rootDir,
            allRelativePaths: $allRelativePaths,
            targetsByPath: $targetsByPath,
            crossFileIndex: $crossFileIndex,
            phpParser: $phpParser,
        );

        $baselineFingerprints = $config->baseline !== null
            ? $this->baselineManager->load($config->baseline)
            : [];

        $enabledRules = array_values(array_filter(
            $this->registry->all(),
            static fn (RuleInterface $rule): bool => $config->isRuleEnabled($rule)
        ));

        $findings = [];
        $suppressedCount = 0;
        $errors = $collectorErrors;

        foreach ($targets as $target) {
            $inlineSuppressions = $target->isFile()
                ? $this->suppressionParser->parse($target->content)
                : ['file' => [], 'lines' => []];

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

                    if (
                        $this->suppressionParser->isSuppressed($inlineSuppressions, $finding->ruleId, $finding->line)
                        || $config->isFindingIgnored($finding)
                        || isset($baselineFingerprints[$finding->fingerprint()])
                    ) {
                        $suppressedCount++;
                        continue;
                    }

                    $findings[] = $finding;
                }
            }
        }

        // Deduplicate identical findings (ruleId + target + line + description)
        $unique = [];
        $deduped = [];
        foreach ($findings as $finding) {
            $key = $finding->ruleId . '|' . $finding->target . '|' . ($finding->line ?? 0) . '|' . md5($finding->description);
            if (!isset($unique[$key])) {
                $unique[$key] = true;
                $deduped[] = $finding;
            }
        }

        // Sort: highest severity first, then target path, then line number
        usort($deduped, static function (Finding $a, Finding $b): int {
            $sevCmp = $b->severity->weight() <=> $a->severity->weight();
            if ($sevCmp !== 0) {
                return $sevCmp;
            }
            $targetCmp = strcmp($a->target, $b->target);
            if ($targetCmp !== 0) {
                return $targetCmp;
            }

            return ($a->line ?? 0) <=> ($b->line ?? 0);
        });

        return new ScanResult(
            findings: $deduped,
            targetsScanned: count($targets),
            rulesExecuted: count($enabledRules),
            suppressedCount: $suppressedCount,
            durationSeconds: round(microtime(true) - $start, 4),
            errors: $errors,
            scannedTargets: $allRelativePaths,
        );
    }
}
