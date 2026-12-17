<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\Config;
use SentinelAudit\Parsers\CrossFileTaintIndex;
use SentinelAudit\Parsers\EnvParser;
use SentinelAudit\Parsers\HtmlFormParser;
use SentinelAudit\Parsers\JsAnalyzer;
use SentinelAudit\Parsers\PhpAstParser;
use SentinelAudit\Parsers\PhpSymbolIndex;
use SentinelAudit\Parsers\PhpTaintAnalyzer;
use SentinelAudit\Parsers\ProjectSchema;
use SentinelAudit\Parsers\VueSfcParser;

final class ScanContext
{
    public Config $config;
    public ProjectSchema $schema;
    public ?string $rootDir;
    /** @var list<string> */
    public array $allRelativePaths;
    /** @var array<string, ScanTarget> */
    public array $targetsByPath;
    public ?CrossFileTaintIndex $crossFileIndex;
    public ?PhpSymbolIndex $symbolIndex;
    public PhpAstParser $phpParser;
    public PhpTaintAnalyzer $taintAnalyzer;
    public HtmlFormParser $htmlParser;
    public VueSfcParser $vueParser;
    public JsAnalyzer $jsAnalyzer;
    public EnvParser $envParser;
    private bool $crossFileIndexBuilt = false;

    /**
     * @param list<string> $allRelativePaths
     * @param array<string, ScanTarget> $targetsByPath
     */
    public function __construct(
        Config $config,
        ProjectSchema $schema,
        ?string $rootDir = null,
        array $allRelativePaths = [],
        array $targetsByPath = [],
        ?CrossFileTaintIndex $crossFileIndex = null,
        ?PhpAstParser $phpParser = null,
        ?PhpTaintAnalyzer $taintAnalyzer = null,
        ?HtmlFormParser $htmlParser = null,
        ?VueSfcParser $vueParser = null,
        ?JsAnalyzer $jsAnalyzer = null,
        ?EnvParser $envParser = null,
        ?PhpSymbolIndex $symbolIndex = null
    ) {
        $this->config = $config;
        $this->schema = $schema;
        $this->rootDir = $rootDir;
        $this->allRelativePaths = $allRelativePaths;
        $this->targetsByPath = $targetsByPath;
        $this->crossFileIndex = $crossFileIndex;
        $this->crossFileIndexBuilt = $crossFileIndex !== null;
        $this->symbolIndex = $symbolIndex;
        $this->phpParser = $phpParser ?? new PhpAstParser();
        $this->taintAnalyzer = $taintAnalyzer ?? new PhpTaintAnalyzer();
        $this->htmlParser = $htmlParser ?? new HtmlFormParser();
        $this->vueParser = $vueParser ?? new VueSfcParser();
        $this->jsAnalyzer = $jsAnalyzer ?? new JsAnalyzer();
        $this->envParser = $envParser ?? new EnvParser();
    }

    public function hasComposerAuditTarget(): bool
    {
        foreach ($this->targetsByPath as $target) {
            if ($target->type->value === TargetType::COMPOSER_AUDIT) {
                return true;
            }
        }

        return false;
    }

    public function symbolIndex(): PhpSymbolIndex
    {
        if ($this->symbolIndex === null) {
            $this->symbolIndex = PhpSymbolIndex::build($this->targetsByPath, $this->phpParser);
        }

        return $this->symbolIndex;
    }

    public function crossFileIndex(): ?CrossFileTaintIndex
    {
        if (!$this->crossFileIndexBuilt) {
            $built = CrossFileTaintIndex::build(
                $this->targetsByPath,
                $this->phpParser,
                $this->symbolIndex(),
                $this->taintAnalyzer
            );
            $this->crossFileIndex = $built;
            $this->crossFileIndexBuilt = true;
        }

        return $this->crossFileIndex;
    }
}
