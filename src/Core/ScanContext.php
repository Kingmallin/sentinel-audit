<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\Config;
use SentinelAudit\Parsers\CrossFileTaintIndex;
use SentinelAudit\Parsers\EnvParser;
use SentinelAudit\Parsers\HtmlFormParser;
use SentinelAudit\Parsers\JsAnalyzer;
use SentinelAudit\Parsers\PhpAstParser;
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
    public PhpAstParser $phpParser;
    public PhpTaintAnalyzer $taintAnalyzer;
    public HtmlFormParser $htmlParser;
    public VueSfcParser $vueParser;
    public JsAnalyzer $jsAnalyzer;
    public EnvParser $envParser;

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
        ?EnvParser $envParser = null
    ) {
        $this->config = $config;
        $this->schema = $schema;
        $this->rootDir = $rootDir;
        $this->allRelativePaths = $allRelativePaths;
        $this->targetsByPath = $targetsByPath;
        $this->crossFileIndex = $crossFileIndex;
        $this->phpParser = $phpParser ?? new PhpAstParser();
        $this->taintAnalyzer = $taintAnalyzer ?? new PhpTaintAnalyzer();
        $this->htmlParser = $htmlParser ?? new HtmlFormParser();
        $this->vueParser = $vueParser ?? new VueSfcParser();
        $this->jsAnalyzer = $jsAnalyzer ?? new JsAnalyzer();
        $this->envParser = $envParser ?? new EnvParser();
    }
}
